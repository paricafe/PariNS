//! Shared query semantics and one deadline for the complete upstream operation.

use std::{
    borrow::Cow,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::FutureExt;
use hickory_proto::op::{Message, ResponseCode};

use crate::{
    cache::{Cache, Failure, LookupOutcome},
    config::{CacheConfig, CoalescingConfig, Config, EcsConfig, ResolutionMode},
    ecs::{self, Context},
    filter_subscriptions::handle::PolicyHandle,
    flight::{Answer, Flights, Hold, Role},
    metrics::{Counter, Guard, Metrics, Timer},
    policy::Policy,
    protocol::{self, Request},
    query_log::{QueryLog, Trace},
    striped::StripedArc,
};

mod refresh;
mod wire;
pub use refresh::Snapshot as RefreshSnapshot;
pub(crate) use wire::SyncWireOutcome;

struct Generation {
    cache: Arc<Cache>,
    flights: Mutex<(u64, Arc<Flights>)>,
    refresh: Arc<refresh::Refresh>,
}

impl Generation {
    fn new(cache: CacheConfig, coalescing: &CoalescingConfig) -> Self {
        Self {
            cache: Arc::new(Cache::new(cache)),
            flights: Mutex::new((0, Arc::new(Flights::new(coalescing.clone())))),
            refresh: Arc::new(refresh::Refresh::default()),
        }
    }

    fn flights(&self, epoch: u64, config: &CoalescingConfig) -> Arc<Flights> {
        let mut current = self.flights.lock().expect("flight generation poisoned");
        if current.0 == epoch {
            return current.1.clone();
        }
        let flights = Arc::new(Flights::new(config.clone()));
        if epoch > current.0 {
            *current = (epoch, flights.clone());
        }
        flights
    }
}

pub(crate) struct Delivery<'a> {
    metrics: Option<Cow<'a, Arc<Metrics>>>,
    log: Option<Box<crate::query_log::Pending<'a>>>,
    delivered: bool,
}

impl Delivery<'_> {
    pub(crate) fn delivered(mut self) {
        self.delivered = true;
        if let Some(log) = self.log.take() {
            log.deliver();
        }
    }

    pub(crate) fn into_owned(mut self) -> Delivery<'static> {
        assert!(
            self.log.is_none(),
            "only synchronous wire hits can move between tasks"
        );
        Delivery {
            metrics: self
                .metrics
                .take()
                .map(|metrics| Cow::Owned(metrics.into_owned())),
            log: None,
            delivered: self.delivered,
        }
    }
}

impl Drop for Delivery<'_> {
    fn drop(&mut self) {
        if let Some(metrics) = &self.metrics {
            metrics.inc(if self.delivered {
                Counter::Completed
            } else {
                Counter::Cancelled
            });
        }
    }
}

pub struct Reply {
    pub message: Message,
    pub udp_limit: usize,
    pub padding: protocol::Padding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ForcedShutdown {
    ListenerDrain = 1,
    ListenerFailed,
    DohDrain,
    DotDrain,
    QuicDrain,
    TaskAborted,
    TaskPanic,
    ManagedStopTimeout,
}

impl ForcedShutdown {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::ListenerDrain,
            2 => Self::ListenerFailed,
            3 => Self::DohDrain,
            4 => Self::DotDrain,
            5 => Self::QuicDrain,
            6 => Self::TaskAborted,
            7 => Self::TaskPanic,
            8 => Self::ManagedStopTimeout,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ListenerDrain => "listener_drain",
            Self::ListenerFailed => "listener_failed",
            Self::DohDrain => "doh_drain",
            Self::DotDrain => "dot_drain",
            Self::QuicDrain => "quic_drain",
            Self::TaskAborted => "task_aborted",
            Self::TaskPanic => "task_panic",
            Self::ManagedStopTimeout => "managed_stop_timeout",
        }
    }
}

pub(crate) enum Source {
    Forward(Box<crate::upstreams::Pool>),
    Recursive(Box<crate::recursion::Recursion>),
}

impl Source {
    fn new(config: &Config) -> anyhow::Result<Self> {
        Ok(match config.resolution.mode {
            ResolutionMode::Forward => Self::Forward(Box::new(crate::upstreams::Pool::new(
                &config.upstreams,
                config,
            )?)),
            ResolutionMode::Recursive => Self::Recursive(Box::new(
                crate::recursion::Recursion::new(&config.recursion, config.listen)?,
            )),
        })
    }

    async fn exchange(
        &self,
        query: &Message,
        deadline: tokio::time::Instant,
        operation: &crate::upstreams::diagnostics::Operation,
    ) -> anyhow::Result<crate::upstreams::Exchange> {
        match self {
            Self::Forward(pool) => pool.exchange_observed(query, deadline, operation).await,
            Self::Recursive(recursion) => Ok(crate::upstreams::Exchange {
                message: {
                    operation.mark_sent();
                    tokio::time::timeout_at(deadline, recursion.exchange(query)).await??
                },
                upstream: "recursive".into(),
            }),
        }
    }

    fn shutdown(&self) {
        match self {
            Self::Forward(pool) => pool.shutdown(),
            Self::Recursive(recursion) => recursion.shutdown(),
        }
    }

    fn validation_failed(&self, response: &Message) -> bool {
        matches!(self, Self::Recursive(_)) && crate::recursion::is_bogus(response)
    }

    fn authenticates(&self) -> bool {
        matches!(self, Self::Recursive(_))
    }
}

#[derive(Default)]
struct RefreshLifecycle {
    closed: bool,
    retired: Vec<Arc<refresh::Refresh>>,
}

pub struct Resolver {
    upstream: Arc<Source>,
    timeout: Duration,
    ecs: EcsConfig,
    generation: StripedArc<Generation>,
    coalescing: CoalescingConfig,
    metrics: Arc<Metrics>,
    policy: Arc<PolicyHandle>,
    query_log: Arc<QueryLog>,
    refresh_lifecycle: Mutex<RefreshLifecycle>,
    shutdown_clean: AtomicBool,
    shutdown_forced: AtomicU8,
}

impl Resolver {
    pub fn from_config(config: &Config) -> Self {
        Self::try_from_config(config).expect("validated resolver configuration")
    }

    pub fn try_from_config(config: &Config) -> anyhow::Result<Self> {
        let services = crate::runtime_services::RuntimeServices::ephemeral(
            crate::storage::RuntimeSettings::from_config(config),
        );
        Self::with_services(config, services)
    }

    pub fn with_services(
        config: &Config,
        services: Arc<crate::runtime_services::RuntimeServices>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            config.filter_subscriptions.effective().next().is_none(),
            "subscription_material_missing: subscriptions require a prepared policy"
        );
        Self::with_services_and_policy(config, services, PolicyHandle::new(config.load_policy()?))
    }

    pub fn with_services_and_policy(
        config: &Config,
        services: Arc<crate::runtime_services::RuntimeServices>,
        policy: Arc<PolicyHandle>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            upstream: Arc::new(Source::new(config)?),
            timeout: Duration::from_millis(config.query_timeout_ms),
            ecs: config.ecs.clone(),
            generation: StripedArc::new(Arc::new(Generation::new(
                config.cache.clone(),
                &config.coalescing,
            ))),
            coalescing: config.coalescing.clone(),
            metrics: services.metrics.clone(),
            policy,
            query_log: services.query_log.clone(),
            refresh_lifecycle: Mutex::default(),
            shutdown_clean: AtomicBool::new(false),
            shutdown_forced: AtomicU8::new(0),
        })
    }

    pub async fn resolve(&self, bytes: &[u8], peer: IpAddr) -> Option<Reply> {
        self.resolve_with_transport(bytes, peer, "unknown").await
    }

    pub fn query_log(&self) -> Arc<QueryLog> {
        self.query_log.clone()
    }

    pub(crate) fn log_rejected(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
        reply: Option<&Message>,
    ) {
        self.rejected_for_delivery(bytes, peer, transport, reply)
            .delivered();
    }

    pub(crate) fn rejected_for_delivery(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
        reply: Option<&Message>,
    ) -> Delivery<'_> {
        let mut log = self.query_log.pending_wire(bytes, peer, transport);
        if let Some(log) = &mut log {
            log.resolve(reply);
        }
        Delivery {
            metrics: None,
            log: log.map(Box::new),
            delivered: false,
        }
    }

    pub async fn resolve_with_transport(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
    ) -> Option<Reply> {
        let (reply, delivery) = self.resolve_for_delivery(bytes, peer, transport).await;
        delivery.delivered();
        reply
    }

    pub(crate) async fn resolve_for_delivery(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
    ) -> (Option<Reply>, Delivery<'_>) {
        self.resolve_tracked(bytes, peer, transport, self.metrics.track(Timer::Request))
            .await
    }

    pub(crate) async fn resolve_tracked(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
        mut guard: Guard<'_>,
    ) -> (Option<Reply>, Delivery<'_>) {
        let query = protocol::decode(bytes).ok();
        let mut log = self.query_log.pending(query.as_ref(), peer, transport);
        let mut untraced = Trace::default();
        let trace = log.as_mut().map_or(&mut untraced, |log| &mut log.trace);
        let request = protocol::request_from_decoded(bytes, query);
        let reply = self.resolve_inner(request, peer, trace).await;
        if let Some(log) = &mut log {
            log.resolve(reply.as_ref().map(|r| &r.message));
        }
        self.metrics
            .inc(match reply.as_ref().map(|r| r.message.response_code) {
                Some(ResponseCode::NoError) => Counter::ResponsesNoerror,
                Some(ResponseCode::NXDomain) => Counter::ResponsesNxdomain,
                Some(ResponseCode::ServFail) => Counter::ResponsesServfail,
                Some(ResponseCode::Refused) => Counter::ResponsesRefused,
                Some(_) => Counter::ResponsesOther,
                None => Counter::Dropped,
            });
        guard.defer();
        (
            reply,
            Delivery {
                metrics: Some(Cow::Borrowed(&self.metrics)),
                log: log.map(Box::new),
                delivered: false,
            },
        )
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy.snapshot().policy.semantic_digest()
    }
    pub(crate) fn force_shutdown(&self, cause: ForcedShutdown) {
        let _ = self.shutdown_forced.compare_exchange(
            0,
            cause as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.upstream.shutdown();
    }
    pub fn forced_shutdown(&self) -> Option<ForcedShutdown> {
        ForcedShutdown::from_u8(self.shutdown_forced.load(Ordering::Acquire))
    }
    pub fn upstream_diagnostics(&self) -> Option<serde_json::Value> {
        match &*self.upstream {
            Source::Forward(pool) => Some(pool.diagnostics_snapshot()),
            Source::Recursive(_) => None,
        }
    }
    pub fn resolution_mode(&self) -> ResolutionMode {
        match &*self.upstream {
            Source::Forward(_) => ResolutionMode::Forward,
            Source::Recursive(_) => ResolutionMode::Recursive,
        }
    }
    pub fn recursion_metrics(&self) -> Vec<(&'static str, &'static str, u64, bool)> {
        match &*self.upstream {
            Source::Recursive(recursion) => recursion.metrics(),
            Source::Forward(_) => Vec::new(),
        }
    }
    fn generation(&self) -> std::sync::RwLockReadGuard<'_, Arc<Generation>> {
        self.generation.read()
    }
    pub fn refresh_metrics(&self) -> Vec<(&'static str, &'static str, u64, bool)> {
        let generation = self.generation().clone();
        let refresh = generation.refresh.snapshot();
        let (useful, unused) = generation.cache.refresh_outcomes();
        vec![
            (
                "refresh_active",
                "Running background refreshes and cache fills.",
                refresh.active as u64,
                true,
            ),
            (
                "refresh_scheduled",
                "Started background refreshes and cache fills.",
                refresh.scheduled,
                false,
            ),
            (
                "refresh_success",
                "Background refreshes and cache fills that stored an answer.",
                refresh.success,
                false,
            ),
            (
                "refresh_failure",
                "Background refreshes and cache fills that stored no answer.",
                refresh.failure,
                false,
            ),
            (
                "refresh_rejected_duplicate",
                "Prefetches refused because the same key was already refreshing.",
                refresh.rejected_duplicate,
                false,
            ),
            (
                "refresh_rejected_cooldown",
                "Prefetches refused because the key failed within the backoff.",
                refresh.rejected_cooldown,
                false,
            ),
            (
                "refresh_rejected_budget",
                "Prefetches refused by the in-flight or rate limit.",
                refresh.rejected_budget,
                false,
            ),
            (
                "refresh_cancelled_fill_rejected",
                "Sent queries of departed callers that the refresh budget refused to finish.",
                refresh.cancelled_fill_rejected,
                false,
            ),
            (
                "refresh_useful",
                "Refreshed entries that a lookup returned before they expired.",
                useful,
                false,
            ),
            (
                "refresh_unused",
                "Refreshed entries that expired or left the cache before a lookup returned them.",
                unused,
                false,
            ),
        ]
    }
    pub fn recursion_diagnostics(&self) -> Option<serde_json::Value> {
        match &*self.upstream {
            Source::Recursive(recursion) => Some(recursion.diagnostics_snapshot()),
            Source::Forward(_) => None,
        }
    }
    pub(crate) fn finish_shutdown(&self) {
        self.shutdown_clean.store(
            self.shutdown_forced.load(Ordering::Acquire) == 0,
            Ordering::Release,
        );
    }
    pub fn is_quiescent(&self) -> bool {
        self.shutdown_clean.load(Ordering::Acquire)
    }

    pub fn replace_policy(&self, policy: Policy) -> anyhow::Result<()> {
        self.policy.try_publish(policy)
    }
    pub(crate) fn replace_policy_with(
        &self,
        policy: Policy,
        before_publish: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.policy.try_publish_with(policy, before_publish)
    }

    pub fn cache(&self) -> Arc<Cache> {
        self.generation().cache.clone()
    }

    pub fn replace_cache(&self, config: CacheConfig) {
        let next = Arc::new(Generation::new(config, &self.coalescing));
        // Shutdown must observe both publication and retirement, or neither.
        let mut lifecycle = self
            .refresh_lifecycle
            .lock()
            .expect("refresh lifecycle poisoned");
        if lifecycle.closed {
            next.refresh.cancel();
        }
        let current = self.generation.replace(next);
        current.refresh.cancel();
        lifecycle
            .retired
            .retain(|refresh| refresh.snapshot().active > 0);
        if current.refresh.snapshot().active > 0 {
            lifecycle.retired.push(current.refresh.clone());
        }
        drop(lifecycle);
    }

    pub fn refresh_snapshot(&self) -> RefreshSnapshot {
        self.generation().refresh.snapshot()
    }

    pub async fn shutdown_refresh(&self) {
        self.upstream.shutdown();
        let (current, retired) = {
            let mut lifecycle = self
                .refresh_lifecycle
                .lock()
                .expect("refresh lifecycle poisoned");
            lifecycle.closed = true;
            (self.generation().refresh.clone(), lifecycle.retired.clone())
        };
        current.shutdown().await;
        for refresh in retired {
            refresh.shutdown().await;
        }
        self.refresh_lifecycle
            .lock()
            .expect("refresh lifecycle poisoned")
            .retired
            .clear();
    }

    async fn resolve_inner(
        &self,
        request: Request,
        peer: IpAddr,
        trace: &mut Trace,
    ) -> Option<Reply> {
        let policy_generation = self.policy.snapshot();
        let policy = &policy_generation.policy;
        let generation = self.generation().clone();
        let cache = generation.cache.clone();
        let epoch = cache.epoch();
        let query = match request {
            Request::Drop => return None,
            Request::Reply(message, padding) => {
                return Some(Reply {
                    message,
                    udp_limit: 512,
                    padding,
                });
            }
            Request::Forward(query) => query,
        };
        let udp_limit = protocol::udp_limit(&query);
        let padding = protocol::Padding::from_query(&query);
        let context = match Context::classify(&query, peer, &self.ecs) {
            Ok(context) => context,
            Err(code) => {
                return Some(Reply {
                    message: protocol::error_response(&query, code),
                    udp_limit,
                    padding,
                });
            }
        };
        if self.resolution_mode() == ResolutionMode::Recursive && !query.recursion_desired {
            let mut message = protocol::error_response(&query, ResponseCode::Refused);
            context.finish(&query, &mut message, None);
            return Some(Reply {
                message,
                udp_limit,
                padding,
            });
        }
        if let Some((mut message, block)) = policy.block_query(&query) {
            trace.cache = Some("blocked");
            trace.block = Some(block);
            self.metrics.inc(Counter::QueryBlocked);
            context.finish(&query, &mut message, None);
            return Some(Reply {
                message,
                udp_limit,
                padding,
            });
        }
        let cached = cache.lookup_with_decision(&query, context.outgoing, Instant::now(), false);
        self.metrics.record_cache_lookup(cached.decision);
        trace.cache_lookup = Some(cached.decision);
        let (stale_eligible, response_has_cname, response) = if let Some(mut hit) = cached.hit {
            trace.cache_scope = Some(hit.scope.tag());
            trace.cache = Some(if hit.failure.is_some() {
                "servfail"
            } else {
                "fresh"
            });
            self.metrics.inc(Counter::CacheHits);
            if hit.refresh {
                let outbound = context.outbound_query(&query);
                let work = Exchange {
                    upstream: self.upstream.clone(),
                    timeout: self.timeout,
                    cache: cache.clone(),
                    query: query.clone(),
                    context: context.clone(),
                    outbound: outbound.clone(),
                    epoch,
                    metrics: self.metrics.clone(),
                    trace_enabled: self.query_log.begin().is_some(),
                    sent: Default::default(),
                };
                let sent = work.sent.clone();
                let flights = generation.flights(epoch, &self.coalescing);
                let metrics = self.metrics.clone();
                generation.refresh.schedule(
                    &outbound,
                    epoch,
                    &cache.config().prefetch,
                    refresh::Purpose::Prefetch,
                    || {
                        let joined = flights.join(&outbound, work.run(true).boxed(), sent);
                        metrics.inc(match &joined {
                            Ok((_, role, _)) => flight_counter(role),
                            Err(()) => Counter::FlightRejected,
                        });
                        async move {
                            match joined {
                                Ok((mut hold, _, _)) => hold.result().await.admitted,
                                Err(()) => false,
                            }
                        }
                    },
                );
            }
            hit.message.metadata.authentic_data = hit.authentic;
            (
                hit.failure == Some(Failure::StaleFallback),
                hit.has_cname,
                Ok((hit.message, hit.scope.reply_scope(context.outgoing))),
            )
        } else {
            self.metrics.inc(Counter::CacheMisses);
            let outbound = context.outbound_query(&query);
            let wire_query = outbound.clone();
            let sent = Arc::new(AtomicBool::new(false));
            let exchange = Exchange {
                upstream: self.upstream.clone(),
                timeout: self.timeout,
                cache: cache.clone(),
                query: query.clone(),
                context: context.clone(),
                outbound,
                epoch,
                metrics: self.metrics.clone(),
                trace_enabled: self.query_log.begin().is_some(),
                sent: sent.clone(),
            };
            let work = exchange.run(false).boxed();
            let flights = generation.flights(epoch, &self.coalescing);
            let result = match flights.join(&wire_query, work, sent) {
                Ok((hold, role, sent)) => {
                    self.metrics.inc(flight_counter(&role));
                    let mut waiting = Waiting {
                        hold: Some(hold),
                        sent,
                        fill: (cached.decision.outcome == LookupOutcome::Miss).then(|| Fill {
                            refresh: &generation.refresh,
                            query: &wire_query,
                            epoch,
                            config: &cache.config().prefetch,
                        }),
                    };
                    let result = waiting.result().await;
                    if !result.cached {
                        use crate::query_log::UpstreamRelation as Relation;
                        trace.upstream_relation = Some(match role {
                            Role::Leader => Relation::Leader,
                            Role::Bypass => Relation::Bypass,
                            Role::Joined if result.prefetch => Relation::PrefetchFollower,
                            Role::Joined => Relation::Follower,
                        });
                    }
                    result
                }
                Err(()) => {
                    self.metrics.inc(Counter::FlightRejected);
                    Answer::default()
                }
            };
            trace.cache = Some(if result.cached {
                if matches!(&result.response, Ok((m, _)) if m.response_code == ResponseCode::ServFail)
                {
                    "servfail"
                } else {
                    "fresh"
                }
            } else if result.response.is_err() {
                "error"
            } else {
                "upstream"
            });
            trace.upstream = result.upstream;
            trace.outgoing_ecs = result.outgoing_ecs;
            trace.cache_store = result.cache_store;
            trace.cache_scope = result.cache_scope;
            trace.upstream_trace = result.upstream_trace;
            trace.failure_stage = result.failure_stage;
            trace.failure_reason = result.failure_reason;
            (result.stale_eligible, true, result.response)
        };
        let (response_has_cname, response) = if stale_eligible
            && let crate::cache::LookupResult {
                hit: Some(mut hit),
                decision,
            } = cache.lookup_with_decision(&query, context.outgoing, Instant::now(), true)
        {
            self.metrics.record_cache_lookup(decision);
            trace.cache_lookup = Some(decision);
            trace.cache_scope = Some(hit.scope.tag());
            trace.cache = Some(if hit.stale { "stale" } else { "fresh" });
            hit.message.metadata.authentic_data = hit.authentic;
            (
                hit.has_cname,
                Ok((hit.message, hit.scope.reply_scope(context.outgoing))),
            )
        } else {
            (response_has_cname, response)
        };
        let (mut message, scope) = response.unwrap_or_else(|()| {
            (
                protocol::error_response(&query, ResponseCode::ServFail),
                None,
            )
        });
        let mut authentic = self.authentic(&query, message.metadata.authentic_data);
        if response_has_cname && let Some(block) = policy.apply_response(&query, &mut message) {
            trace.cache = Some("blocked");
            trace.block = Some(block);
            self.metrics.inc(Counter::ResponseBlocked);
            authentic = false;
        }
        context.finish(&query, &mut message, scope);
        message.metadata.authentic_data =
            authentic && message.response_code != ResponseCode::ServFail;
        Some(Reply {
            message,
            udp_limit,
            padding,
        })
    }

    fn authentic(&self, query: &Message, validated: bool) -> bool {
        self.upstream.authenticates()
            && validated
            && (query.metadata.authentic_data
                || query.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok))
    }
}

fn flight_counter(role: &Role) -> Counter {
    match role {
        Role::Bypass => Counter::FlightBypassed,
        Role::Leader => Counter::FlightLeaders,
        Role::Joined => Counter::FlightJoined,
    }
}

struct Exchange {
    upstream: Arc<Source>,
    timeout: Duration,
    cache: Arc<Cache>,
    query: Message,
    context: Context,
    outbound: Message,
    epoch: u64,
    metrics: Arc<Metrics>,
    trace_enabled: bool,
    sent: Arc<AtomicBool>,
}

struct Waiting<'a> {
    hold: Option<Hold>,
    sent: Arc<AtomicBool>,
    fill: Option<Fill<'a>>,
}

struct Fill<'a> {
    refresh: &'a Arc<refresh::Refresh>,
    query: &'a Message,
    epoch: u64,
    config: &'a crate::config::PrefetchConfig,
}

impl Waiting<'_> {
    async fn result(&mut self) -> Answer {
        let answer = self
            .hold
            .as_mut()
            .expect("unfinished upstream work")
            .result()
            .await;
        self.hold = None;
        answer
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let (Some(hold), Some(fill)) = (self.hold.take(), self.fill.take())
            && let Some(mut hold) = hold.leave()
            && self.sent.load(Ordering::Acquire)
        {
            fill.refresh.schedule(
                fill.query,
                fill.epoch,
                fill.config,
                refresh::Purpose::Fill,
                || async move { hold.result().await.admitted },
            );
        }
    }
}

impl Exchange {
    async fn run(mut self, refreshing: bool) -> Answer {
        let now = Instant::now();
        let hit = if refreshing {
            self.cache
                .peek(&self.query, self.context.outgoing, now, false)
                .filter(|hit| !hit.refresh)
        } else {
            let result = self
                .cache
                .lookup_after_miss(&self.query, self.context.outgoing, now);
            if result.hit.is_some() {
                self.metrics.record_cache_lookup(result.decision);
                self.metrics.inc(Counter::CacheHits);
            }
            result.hit
        };
        if let Some(hit) = hit {
            let mut message = hit.message;
            message.metadata.authentic_data = hit.authentic;
            return Answer {
                response: Ok((message, hit.scope.reply_scope(self.context.outgoing))),
                stale_eligible: hit.failure == Some(Failure::StaleFallback),
                cached: true,
                cache_scope: Some(hit.scope.tag()),
                prefetch: refreshing,
                ..Answer::default()
            };
        }
        let _timer = self.metrics.track(Timer::Upstream);
        let operation = crate::upstreams::diagnostics::Operation::with_metrics(
            self.trace_enabled,
            self.metrics.clone(),
        )
        .reporting_sent(self.sent.clone());
        let mut retried = false;
        let mut endpoint = None;
        let deadline = tokio::time::Instant::now() + self.timeout;
        let result = async {
            let exchange = self
                .upstream
                .exchange(&self.outbound, deadline, &operation)
                .await?;
            endpoint = Some(exchange.upstream);
            let mut response = exchange.message;
            if response.response_code == ResponseCode::Refused
                && self
                    .context
                    .outgoing
                    .is_some_and(|ecs| ecs.source_prefix() > 0)
            {
                retried = true;
                self.metrics.inc(Counter::EcsRetries);
                let mut anonymous = self.context.outgoing.expect("nonzero ECS checked above");
                anonymous.set_source_prefix(0);
                anonymous.set_addr(if anonymous.addr().is_ipv4() {
                    "0.0.0.0".parse().unwrap()
                } else {
                    "::".parse().unwrap()
                });
                ecs::set_subnet(&mut self.outbound, Some(anonymous));
                endpoint = None;
                let exchange = self
                    .upstream
                    .exchange(&self.outbound, deadline, &operation)
                    .await?;
                endpoint = Some(exchange.upstream);
                response = exchange.message;
            }
            Ok::<_, anyhow::Error>(response)
        }
        .await;
        let bogus = result
            .as_ref()
            .is_ok_and(|response| self.upstream.validation_failed(response));
        let failed = match &result {
            Ok(response) => response.response_code == ResponseCode::ServFail,
            Err(error) => {
                if error.is::<tokio::time::error::Elapsed>() {
                    self.metrics.inc(Counter::UpstreamTimeouts);
                }
                true
            }
        };
        if failed {
            self.metrics.inc(Counter::UpstreamFailures);
        }
        let upstream_trace = operation.trace();
        let failure =
            result
                .is_err()
                .then(|| {
                    upstream_trace
                        .as_ref()
                        .and_then(|trace| {
                            trace.attempts.iter().rev().find(|a| {
                                a.outcome == crate::upstreams::diagnostics::Outcome::Failed
                            })
                        })
                        .map(|a| (a.stage, a.reason))
                })
                .flatten();
        let mut answer = Answer {
            stale_eligible: !retried,
            upstream: endpoint,
            outgoing_ecs: crate::query_log::subnet(&self.outbound),
            upstream_trace,
            failure_stage: failure.map(|f| f.0),
            failure_reason: failure.and_then(|f| f.1),
            prefetch: refreshing,
            ..Answer::default()
        };
        if let Ok(response) = result {
            let decision = self.context.response_scope(&response);
            let servfail = response.response_code == ResponseCode::ServFail;
            let store = (!retried).then(|| {
                let scope = if decision.supersede.is_some() {
                    decision.supersede.filter(|_| !servfail)
                } else if servfail {
                    self.context.source_scope()
                } else {
                    decision.cache
                };
                let store = scope.map_or_else(
                    || self.cache.record_unusable_scope(),
                    |scope| {
                        if servfail {
                            self.cache.insert_failure_if_epoch(
                                &self.query,
                                &response,
                                scope,
                                Instant::now(),
                                self.epoch,
                                if bogus {
                                    Failure::Final
                                } else {
                                    Failure::StaleFallback
                                },
                            )
                        } else if decision.supersede.is_some() {
                            self.cache.supersede_narrower_if_epoch(
                                &self.query,
                                &response,
                                scope,
                                Instant::now(),
                                self.epoch,
                            )
                        } else if refreshing {
                            self.cache.insert_refresh_if_epoch(
                                &self.query,
                                &response,
                                scope,
                                Instant::now(),
                                self.epoch,
                            )
                        } else {
                            self.cache.insert_decision_if_epoch(
                                &self.query,
                                &response,
                                scope,
                                Instant::now(),
                                self.epoch,
                            )
                        }
                    },
                );
                self.metrics.record_cache_store(store);
                store
            });
            answer.admitted = !servfail && store.is_some_and(|store| store.admitted());
            answer.stale_eligible = failed && !retried && !bogus;
            answer.cache_store = store;
            answer.cache_scope = (!retried)
                .then(|| decision.cache.map(|scope| scope.tag()))
                .flatten();
            answer.response = Ok((response, if retried { None } else { decision.reply }));
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, RecordType, rdata::A},
    };

    fn query() -> Message {
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("race.test.").unwrap(),
            RecordType::A,
        ));
        query
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_timing_includes_policy_wait_but_freshness_starts_after_it() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for logged in [false, true] {
            let mut config = Config::parse(include_str!("../parins.example.toml")).unwrap();
            config.query_log.enabled = logged;
            config.query_timeout_ms = 100;
            config.upstreams.servers = vec![upstream.local_addr().unwrap().to_string()];
            let resolver = Arc::new(Resolver::from_config(&config));
            let q = query();
            let mut answer = protocol::error_response(&q, ResponseCode::NoError);
            answer.add_answer(Record::from_rdata(
                q.queries[0].name().clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            ));
            let bytes = q.to_vec().unwrap();
            let mut request = None;
            resolver
                .replace_policy_with(Policy::default(), || {
                    let reader = resolver.clone();
                    request = Some(tokio::spawn(async move {
                        let peer = "127.0.0.1".parse().unwrap();
                        let (_, delivery) = reader
                            .resolve_wire_for_delivery(&bytes, peer, "tcp", false)
                            .await;
                        delivery.delivered();
                    }));
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while resolver.metrics().snapshot().request_inflight != 1 {
                        assert!(
                            Instant::now() < deadline,
                            "request missing during policy wait"
                        );
                        std::thread::yield_now();
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    // In the logged case, place the expiry between request start and policy publication.
                    let age = if logged {
                        Duration::from_secs(60)
                    } else {
                        Duration::ZERO
                    };
                    let cache = resolver.cache();
                    assert!(cache.insert_if_epoch(
                        &q,
                        &answer,
                        crate::ecs::Scope::NoEcs,
                        Instant::now() - age,
                        cache.epoch()
                    ));
                    Ok(())
                })
                .unwrap();
            request.unwrap().await.unwrap();
            let stats = resolver.metrics().snapshot();
            assert_eq!(stats.counters["requests"], 1);
            assert_eq!(stats.counters["completed"], 1);
            assert_eq!(stats.counters["cache_hits"], u64::from(!logged));
            assert_eq!(stats.counters["cache_misses"], u64::from(logged));
            assert_eq!(stats.request_inflight, 0);
            assert_eq!(stats.request_latency.count, 1);
            assert!(stats.request_latency.sum_micros >= 10_000);
        }
    }

    #[tokio::test]
    async fn last_waiter_reads_sent_after_the_other_hold_leaves() {
        let query = query();
        let sent = Arc::new(AtomicBool::new(false));
        let refresh = Arc::new(refresh::Refresh::default());
        let flights = Flights::new(CoalescingConfig {
            enabled: true,
            ..Default::default()
        });
        let work = || std::future::pending::<Answer>().boxed();
        let (other, ..) = flights.join(&query, work(), sent.clone()).unwrap();
        let (mut last, ..) = flights.join(&query, work(), sent.clone()).unwrap();
        let sender = sent.clone();
        last.before_leave = Some(Box::new(move || {
            sender.store(true, Ordering::Release);
            assert!(other.leave().is_none());
        }));
        drop(Waiting {
            hold: Some(last),
            sent,
            fill: Some(Fill {
                refresh: &refresh,
                query: &query,
                epoch: 0,
                config: &Default::default(),
            }),
        });
        assert_eq!(refresh.snapshot().scheduled, 1);
        let (_, role, _) = flights.join(&query, work(), Arc::default()).unwrap();
        assert!(matches!(role, Role::Joined));
        refresh.shutdown().await;
    }

    #[tokio::test]
    async fn foreground_recheck_settles_refresh_without_a_second_miss() {
        use crate::ecs::Scope;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::parse(include_str!("../parins.example.toml")).unwrap();
        config.upstreams.servers = vec![socket.local_addr().unwrap().to_string()];
        let resolver = Resolver::from_config(&config);
        let cache = resolver.cache();
        let query = query();
        let make_exchange = || {
            let (outbound, context) =
                Context::prepare(&query, "127.0.0.1".parse().unwrap(), &EcsConfig::default())
                    .unwrap();
            Exchange {
                upstream: resolver.upstream.clone(),
                timeout: Duration::from_millis(50),
                cache: cache.clone(),
                query: query.clone(),
                context,
                outbound,
                epoch: cache.epoch(),
                metrics: resolver.metrics.clone(),
                trace_enabled: false,
                sent: Arc::default(),
            }
        };
        let now = Instant::now();
        assert!(
            cache
                .lookup_with_decision(&query, None, now, false)
                .hit
                .is_none()
        );
        assert!(!make_exchange().run(false).await.cached);
        assert_eq!(cache.snapshot()["misses"], 1);
        let pending = make_exchange();
        let mut response = protocol::error_response(&query, ResponseCode::NoError);
        response.add_answer(Record::from_rdata(
            query.queries[0].name().clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        assert!(
            cache
                .insert_refresh_if_epoch(&query, &response, Scope::NoEcs, now, cache.epoch())
                .admitted()
        );
        assert!(make_exchange().run(true).await.cached);
        assert_eq!(cache.refresh_outcomes(), (0, 0));
        assert!(pending.run(false).await.cached);
        assert_eq!(cache.refresh_outcomes(), (1, 0));
        assert_eq!(cache.snapshot()["hits"], 1);
        assert_eq!(cache.snapshot()["misses"], 1);
    }
}
