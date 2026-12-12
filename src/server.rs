//! Listener ownership, admission limits, and task lifetime.

use std::{
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

use crate::{
    config::Config,
    metrics::{Counter, Metrics},
    protocol,
    resolver::{ForcedShutdown, Resolver},
    transport::{accept, tcp, udp},
};

pub struct Server {
    config: Config,
    slots: Vec<Slot>,
    tls: Arc<ListenerTls>,
    listeners: Arc<Listeners>,
    services: Arc<crate::runtime_services::RuntimeServices>,
    generation: u64,
    resolver: Arc<Resolver>,
    reload: ReloadHandle,
}

#[derive(Clone)]
pub struct ReloadHandle {
    resolver: Arc<Resolver>,
    certificates: Arc<crate::tls::CertificateSet>,
    filter_file: Option<PathBuf>,
    local_policy: crate::policy::LocalRules,
    filter_settings: crate::filter_subscriptions::settings::Settings,
    filters: Option<Arc<crate::filter_subscriptions::service::Service>>,
    serial: Arc<Mutex<()>>,
    publication_closed: Arc<Mutex<bool>>,
}

impl ReloadHandle {
    pub fn reload(&self) -> Result<()> {
        anyhow::ensure!(
            self.filters.is_none(),
            "subscription reload requires reload_async"
        );
        let _serial = self.serial.lock().expect("reload lock poisoned");
        let policy = self
            .filter_file
            .as_deref()
            .map(crate::policy::Policy::load)
            .transpose()?;
        let prepared = self.certificates.prepare_reload()?;
        let closed = self
            .publication_closed
            .lock()
            .expect("reload publication lock");
        anyhow::ensure!(!*closed, "DNS generation stopped before reload publication");
        if let Some(policy) =
            policy.filter(|policy| policy.semantic_digest() != self.resolver.policy_digest())
        {
            self.resolver.replace_policy_with(policy, || {
                self.certificates.publish(prepared)?;
                Ok(())
            })?;
        } else {
            self.certificates.publish(prepared)?;
        }
        Ok(())
    }

    pub async fn reload_async(&self) -> Result<()> {
        let Some(filters) = &self.filters else {
            let reload = self.clone();
            return tokio::task::spawn_blocking(move || reload.reload()).await?;
        };
        let revision = filters.config_revision();
        let next_revision = revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("filter revision exhausted"))?;
        let reload = self.clone();
        let certificates =
            tokio::task::spawn_blocking(move || reload.certificates.prepare_reload()).await??;
        let local = match &self.filter_file {
            Some(path) => crate::policy::LocalPolicySource::File(path.clone()),
            None => crate::policy::LocalPolicySource::Inline(self.local_policy.clone()),
        };
        let candidate = filters
            .check_config_from_source(
                self.filter_settings.clone(),
                local,
                revision,
                Duration::from_secs(5),
            )
            .await?;
        let _serial = self.serial.lock().expect("reload lock poisoned");
        let closed = self
            .publication_closed
            .lock()
            .expect("reload publication lock");
        anyhow::ensure!(!*closed, "DNS generation stopped before reload publication");
        filters.validate_candidate(&candidate)?;
        self.certificates.publish(certificates)?;
        filters.publish_config(candidate, next_revision);
        Ok(())
    }

    fn close(&self) {
        *self
            .publication_closed
            .lock()
            .expect("reload publication lock") = true;
        if let Some(filters) = &self.filters {
            filters.request_close();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerKind {
    Dns,
    Admin,
    Dot,
    Doh,
    Doh3,
    Doq,
}
impl ListenerKind {
    fn label(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Admin => "admin",
            Self::Dot => "DoT",
            Self::Doh => "DoH",
            Self::Doh3 => "DoH HTTP/3",
            Self::Doq => "DoQ",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerState {
    Running,
    Retrying,
}

#[derive(Debug)]
pub struct Unbound {
    pub detail: String,
    pub in_use: bool,
}
impl std::fmt::Display for Unbound {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.detail)
    }
}
impl std::error::Error for Unbound {}

fn address_in_use(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::AddrInUse)
    })
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ListenerStatus {
    pub kind: ListenerKind,
    pub address: SocketAddr,
    pub state: ListenerState,
    pub error: Option<String>,
    #[serde(skip)]
    in_use: bool,
    #[serde(skip)]
    pub failures: u32,
    #[serde(skip)]
    logged: FailureLog,
    #[serde(skip)]
    recovery_logged: Option<std::time::Instant>,
}

pub struct Listeners {
    status: Mutex<Vec<ListenerStatus>>,
    changed: watch::Sender<()>,
}
const LOG_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Default)]
pub(crate) struct FailureLog(Option<(String, std::time::Instant)>);
impl FailureLog {
    pub(crate) fn due(&mut self, error: &str) -> bool {
        let now = std::time::Instant::now();
        let due = self
            .0
            .as_ref()
            .is_none_or(|(logged, at)| logged != error || now.duration_since(*at) >= LOG_INTERVAL);
        if due {
            self.0 = Some((error.to_owned(), now));
        }
        due
    }
}

impl Listeners {
    pub fn snapshot(&self) -> Vec<ListenerStatus> {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn serving(&self, kind: ListenerKind) -> bool {
        self.running_address(kind).is_some()
    }
    fn running_address(&self, kind: ListenerKind) -> Option<SocketAddr> {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|l| l.kind == kind && l.state == ListenerState::Running)
            .map(|l| l.address)
    }
    pub fn all_running(&self) -> bool {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .all(|l| l.state == ListenerState::Running)
    }
    fn running(&self, index: usize, address: SocketAddr) {
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        let listener = &mut status[index];
        let now = std::time::Instant::now();
        if listener.failures > 0
            && listener
                .recovery_logged
                .is_none_or(|at| now.duration_since(at) >= LOG_INTERVAL)
        {
            eprintln!(
                "PariNS {} {address} listening again after {} failed attempt(s)",
                listener.kind.label(),
                listener.failures
            );
            listener.recovery_logged = Some(now);
        }
        listener.address = address;
        listener.state = ListenerState::Running;
        listener.error = None;
        listener.in_use = false;
        drop(status);
        self.changed.send_replace(());
    }
    fn failed(&self, index: usize, error: &anyhow::Error, failures: u32) {
        let in_use = address_in_use(error);
        let error = format!("{error:#}");
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        let listener = &mut status[index];
        if listener.record_failure(&error, failures) {
            eprintln!(
                "PariNS {} {} unavailable: {error}; retrying automatically",
                listener.kind.label(),
                listener.address
            );
        }
        listener.state = ListenerState::Retrying;
        listener.error = Some(error);
        listener.in_use = in_use;
        listener.failures = failures;
        drop(status);
        self.changed.send_replace(());
    }
}

impl ListenerStatus {
    fn record_failure(&mut self, error: &str, failures: u32) -> bool {
        if failures == 1 {
            self.logged = FailureLog::default();
            self.recovery_logged = None;
        }
        self.logged.due(error)
    }
}

pub(crate) fn backoff(failures: u32) -> Duration {
    Duration::from_secs(5)
        .saturating_mul(1 << failures.saturating_sub(1).min(4))
        .min(Duration::from_secs(60))
}

struct ListenerTls {
    dot: Option<Arc<rustls::ServerConfig>>,
    doh: Option<Arc<rustls::ServerConfig>>,
    doh3: Option<Arc<rustls::ServerConfig>>,
    doq: Option<Arc<rustls::ServerConfig>>,
    max_streams: usize,
    doh_port: tokio::sync::Mutex<u16>,
}

enum Bound {
    Dns(TcpListener, Arc<udp::Socket>),
    Tcp(TcpListener),
    Quic(crate::quic::Listener),
}
impl Bound {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Dns(listener, _) | Self::Tcp(listener) => listener.local_addr(),
            Self::Quic(listener) => listener.local_addr(),
        }
    }
}

struct Slot {
    kind: ListenerKind,
    address: SocketAddr,
    bound: Option<Bound>,
}

async fn bind_slot(
    kind: ListenerKind,
    configured: &mut SocketAddr,
    tls: &ListenerTls,
) -> Result<Bound> {
    use crate::quic::Protocol;
    let shared_port = if configured.port() == 0
        && tls.doh3.is_some()
        && matches!(kind, ListenerKind::Doh | ListenerKind::Doh3)
    {
        let port = tls.doh_port.lock().await;
        configured.set_port(*port);
        Some(port)
    } else {
        None
    };
    let address = *configured;
    let quic = |config: &Option<Arc<rustls::ServerConfig>>, protocol| {
        crate::quic::bind(
            address,
            config.clone().expect("prepared QUIC identity"),
            tls.max_streams,
            protocol,
        )
    };
    let bound = match kind {
        ListenerKind::Dns => {
            let mut retries = if address.port() == 0 { 15 } else { 0 };
            loop {
                let tcp = TcpListener::bind(address)
                    .await
                    .with_context(|| format!("bind DNS TCP {address}"))?;
                let actual = tcp.local_addr()?;
                match udp::Socket::bind(actual).await {
                    Ok(udp) => break Bound::Dns(tcp, Arc::new(udp)),
                    Err(error) if retries > 0 && error.kind() == std::io::ErrorKind::AddrInUse => {
                        retries -= 1;
                    }
                    Err(error) => {
                        return Err(error).with_context(|| format!("bind DNS UDP {actual}"));
                    }
                }
            }
        }
        ListenerKind::Admin | ListenerKind::Dot | ListenerKind::Doh => Bound::Tcp(
            TcpListener::bind(address)
                .await
                .with_context(|| format!("bind {} {address}", kind.label()))?,
        ),
        ListenerKind::Doh3 => Bound::Quic(
            quic(&tls.doh3, Protocol::H3)
                .with_context(|| format!("bind DoH HTTP/3 UDP {address}"))?,
        ),
        ListenerKind::Doq => Bound::Quic(
            quic(&tls.doq, Protocol::Doq).with_context(|| format!("bind DoQ {address}"))?,
        ),
    };
    *configured = bound.local_addr()?;
    if let Some(mut port) = shared_port {
        *port = configured.port();
    }
    Ok(bound)
}

async fn serve_bound(
    kind: ListenerKind,
    bound: Bound,
    tls: &ListenerTls,
    listeners: &Arc<Listeners>,
    ingress: crate::ingress::Ingress,
) -> Result<()> {
    use crate::quic::Protocol;
    match (kind, bound) {
        (_, Bound::Dns(tcp, udp)) => serve_plain(tcp, udp, ingress).await,
        (ListenerKind::Admin, Bound::Tcp(listener)) => crate::admin::serve(listener, ingress).await,
        (ListenerKind::Dot, Bound::Tcp(listener)) => {
            crate::tls::serve(listener, tls.dot.clone().expect("DoT identity"), ingress).await
        }
        (_, Bound::Tcp(listener)) => {
            let h3_port = tls.doh3.as_ref().map(|_| {
                let listeners = listeners.clone();
                Arc::new(move || {
                    listeners
                        .running_address(ListenerKind::Doh3)
                        .map(|address| address.port())
                        .filter(|port| *port != 0)
                }) as crate::doh::H3Port
            });
            crate::doh::serve(
                listener,
                tls.doh.clone().expect("DoH identity"),
                ingress,
                h3_port,
            )
            .await
        }
        (ListenerKind::Doh3, Bound::Quic(listener)) => {
            crate::quic::serve(listener, Protocol::H3, ingress).await
        }
        (_, Bound::Quic(listener)) => crate::quic::serve(listener, Protocol::Doq, ingress).await,
    }
}

async fn supervise(
    index: usize,
    mut slot: Slot,
    tls: Arc<ListenerTls>,
    listeners: Arc<Listeners>,
    runtimes: Arc<Mutex<Vec<Option<Arc<crate::quic::ListenerRuntime>>>>>,
    ingress: crate::ingress::Ingress,
) -> Result<()> {
    const STABLE: Duration = Duration::from_secs(60);
    let mut stop = ingress.stop.clone();
    let mut failures = listeners.snapshot()[index].failures;
    loop {
        let bound = match slot.bound.take() {
            Some(bound) => bound,
            None => {
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    () = tokio::time::sleep(backoff(failures)) => {},
                }
                if *stop.borrow() {
                    return Ok(());
                }
                match bind_slot(slot.kind, &mut slot.address, &tls).await {
                    Ok(bound) => bound,
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        listeners.failed(index, &error, failures);
                        continue;
                    }
                }
            }
        };
        let address = slot.address;
        if let Bound::Quic(listener) = &bound {
            runtimes.lock().expect("QUIC runtimes")[index] = Some(listener.runtime());
        }
        listeners.running(index, address);
        let serving = std::time::Instant::now();
        let result = serve_bound(slot.kind, bound, &tls, &listeners, ingress.clone()).await;
        if *stop.borrow() {
            return result;
        }
        if serving.elapsed() >= STABLE {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        listeners.failed(
            index,
            &result
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("listener stopped unexpectedly")),
            failures,
        );
    }
}

impl Server {
    pub async fn bind_with_filter_service(
        config: Config,
        certificates: Option<Arc<crate::tls::CertificateSet>>,
        services: Arc<crate::runtime_services::RuntimeServices>,
        filters: Arc<crate::filter_subscriptions::service::Service>,
    ) -> Result<Self> {
        anyhow::ensure!(
            filters.ready(),
            "subscription_material_missing: complete policy required before binding"
        );
        let mut server =
            Self::bind_with_policy(config, certificates, services, filters.handle()).await?;
        server.reload.filters = Some(filters);
        Ok(server)
    }
    pub async fn bind(config: Config) -> Result<Self> {
        let services = crate::runtime_services::RuntimeServices::ephemeral(
            crate::storage::RuntimeSettings::from_config(&config),
        );
        Self::bind_with_services(config, None, services).await
    }

    pub async fn bind_with_services(
        config: Config,
        certificates: Option<Arc<crate::tls::CertificateSet>>,
        services: Arc<crate::runtime_services::RuntimeServices>,
    ) -> Result<Self> {
        anyhow::ensure!(
            config.filter_subscriptions.effective().next().is_none(),
            "subscription_material_missing: subscriptions require a prepared policy"
        );
        let policy = crate::filter_subscriptions::handle::PolicyHandle::new(config.load_policy()?);
        Self::bind_with_policy(config, certificates, services, policy).await
    }

    pub async fn bind_with_policy(
        mut config: Config,
        certificates: Option<Arc<crate::tls::CertificateSet>>,
        services: Arc<crate::runtime_services::RuntimeServices>,
        policy: Arc<crate::filter_subscriptions::handle::PolicyHandle>,
    ) -> Result<Self> {
        let certificates = match certificates {
            Some(prepared) => prepared,
            None => {
                let sources = config.certificate_sources();
                tokio::task::spawn_blocking(move || crate::tls::CertificateSet::prepare(sources))
                    .await??
            }
        };
        use crate::tls::CertificateRole as Role;
        let tls = ListenerTls {
            dot: config
                .dot
                .as_ref()
                .map(|_| certificates.server_config(Role::Dot, &[b"dot"]))
                .transpose()?,
            doh: config
                .doh
                .as_ref()
                .map(|_| certificates.server_config(Role::Doh, &[b"h2"]))
                .transpose()?,
            doh3: config
                .doh
                .as_ref()
                .filter(|d| d.http3)
                .map(|_| certificates.server_config(Role::Doh, &[b"h3"]))
                .transpose()?,
            doq: config
                .doq
                .as_ref()
                .map(|_| certificates.server_config(Role::Doq, &[b"doq"]))
                .transpose()?,
            max_streams: config.max_inflight.min(1024),
            doh_port: tokio::sync::Mutex::new(0),
        };
        let mut planned = vec![(ListenerKind::Dns, config.listen)];
        planned.extend(config.admin_listen.map(|a| (ListenerKind::Admin, a)));
        planned.extend(config.dot.as_ref().map(|d| (ListenerKind::Dot, d.listen)));
        if let Some(doh) = &config.doh {
            planned.push((ListenerKind::Doh, doh.listen));
            if doh.http3 {
                planned.push((ListenerKind::Doh3, doh.listen));
            }
        }
        planned.extend(config.doq.as_ref().map(|d| (ListenerKind::Doq, d.listen)));
        let mut slots = Vec::with_capacity(planned.len());
        let mut status = Vec::with_capacity(planned.len());
        let mut unbound = Vec::new();
        for (kind, mut address) in planned {
            let bound = match bind_slot(kind, &mut address, &tls).await {
                Ok(bound) => Some(bound),
                Err(error) => {
                    unbound.push((status.len(), error));
                    None
                }
            };
            match kind {
                ListenerKind::Dns => config.listen = address,
                ListenerKind::Admin => config.admin_listen = Some(address),
                ListenerKind::Dot => config.dot.as_mut().expect("DoT").listen = address,
                ListenerKind::Doh => {
                    config.doh.as_mut().expect("DoH").listen = address;
                }
                ListenerKind::Doh3 => {}
                ListenerKind::Doq => config.doq.as_mut().expect("DoQ").listen = address,
            }
            status.push(ListenerStatus {
                kind,
                address,
                state: ListenerState::Running,
                failures: 0,
                logged: FailureLog::default(),
                recovery_logged: None,
                error: None,
                in_use: false,
            });
            slots.push(Slot {
                kind,
                address,
                bound,
            });
        }
        let resolver = Arc::new(Resolver::with_services_and_policy(
            &config,
            services.clone(),
            policy,
        )?);
        let reload = ReloadHandle {
            resolver: resolver.clone(),
            certificates,
            filter_file: config.filter_file.clone(),
            local_policy: config.filter.clone(),
            filter_settings: config.filter_subscriptions.clone(),
            filters: None,
            serial: Arc::new(Mutex::new(())),
            publication_closed: Arc::new(Mutex::new(false)),
        };
        let listeners = Arc::new(Listeners {
            status: Mutex::new(status),
            changed: watch::channel(()).0,
        });
        for (index, error) in unbound {
            listeners.failed(index, &error, 1);
        }
        Ok(Self {
            config,
            slots,
            tls: Arc::new(tls),
            listeners,
            services,
            generation: 1,
            resolver,
            reload,
        })
    }

    pub fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    pub fn listeners(&self) -> Arc<Listeners> {
        self.listeners.clone()
    }

    pub fn unbound(&self) -> Option<Unbound> {
        let snapshot = self.listeners.snapshot();
        let errors: Vec<_> = snapshot.iter().filter_map(|l| l.error.clone()).collect();
        (!errors.is_empty()).then(|| Unbound {
            detail: errors.join("; "),
            in_use: snapshot.iter().any(|l| l.error.is_some() && l.in_use),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.config.listen
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        self.resolver.metrics()
    }

    pub fn resolver(&self) -> &Arc<Resolver> {
        &self.resolver
    }

    pub fn reload_handle(&self) -> ReloadHandle {
        self.reload.clone()
    }

    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.config.admin_listen
    }

    pub fn encrypted_addrs(&self) -> Vec<(&'static str, SocketAddr)> {
        self.slots
            .iter()
            .filter_map(|slot| {
                Some((
                    match slot.kind {
                        ListenerKind::Dot => "dot",
                        ListenerKind::Doh => "doh",
                        ListenerKind::Doh3 => "doh3",
                        ListenerKind::Doq => "doq",
                        ListenerKind::Dns | ListenerKind::Admin => return None,
                    },
                    slot.address,
                ))
            })
            .collect()
    }

    pub fn publish_health(&self) {
        use crate::runtime_health::State;
        let current = self.services.health.snapshot();
        let state = if self.listeners.all_running() {
            State::Running
        } else {
            State::Degraded
        };
        if current.generation == self.generation && current.state == state {
            return;
        }
        self.services.set_dns_health(
            state,
            self.generation,
            (state != State::Running).then_some("listener_unavailable"),
        );
    }

    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let resolver = self.resolver.clone();
        let metrics = resolver.metrics().clone();
        let run_id = rand::random::<u64>();
        let started = std::time::Instant::now();
        let report = self.config.metrics.interval_secs > 0;
        let period = Duration::from_secs(self.config.metrics.interval_secs.max(1));
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (stopping, stop) = watch::channel(false);
        let ingress = crate::ingress::Ingress {
            resolver: resolver.clone(),
            queries: Arc::new(Semaphore::new(self.config.max_inflight)),
            connections: Arc::new(Semaphore::new(self.config.max_tcp_connections)),
            source_limits: Arc::new(crate::limits::Limiter::new(&self.config.source_limits)),
            stop: stop.clone(),
            io_timeout: Duration::from_millis(self.config.tcp_io_timeout_ms),
            shutdown_grace: Duration::from_millis(self.config.shutdown_grace_ms),
            max_streams: self.config.max_inflight.min(1024),
        };
        let mut changed = self.listeners.changed.subscribe();
        self.publish_health();
        let runtimes = Arc::new(Mutex::new(vec![None; self.slots.len()]));
        let mut supervisors = JoinSet::new();
        for (index, slot) in std::mem::take(&mut self.slots).into_iter().enumerate() {
            supervisors.spawn(supervise(
                index,
                slot,
                self.tls.clone(),
                self.listeners.clone(),
                runtimes.clone(),
                ingress.clone(),
            ));
        }
        tokio::pin!(shutdown);
        let outcome: Result<()> = loop {
            tokio::select! {
                _ = &mut shutdown => break Ok(()),
                _ = changed.changed() => self.publish_health(),
                _ = ticker.tick(), if report => emit_metrics(&metrics, run_id, started, "periodic"),
                Some(result) = supervisors.join_next() => {
                    break match result {
                        Ok(Err(error)) => Err(error),
                        Err(error) => Err(error.into()),
                        Ok(Ok(())) => Err(anyhow::anyhow!("listener supervisor stopped unexpectedly")),
                    };
                }
            }
        };
        self.reload.close();
        let _ = stopping.send(true);
        let drained = timeout(
            ingress
                .shutdown_grace
                .saturating_add(Duration::from_millis(500)),
            async {
                let mut first = Ok(());
                while let Some(result) = supervisors.join_next().await {
                    let result = result.map_err(anyhow::Error::from).and_then(|r| r);
                    if first.is_ok() {
                        first = result;
                    }
                }
                first
            },
        )
        .await;
        match (&drained, &outcome) {
            (Ok(Ok(())), Ok(_)) => {}
            (Err(_), Ok(_)) => resolver.force_shutdown(ForcedShutdown::ListenerDrain),
            _ => resolver.force_shutdown(ForcedShutdown::ListenerFailed),
        }
        supervisors.shutdown().await;
        let runtimes = std::mem::take(&mut *runtimes.lock().expect("QUIC runtimes"));
        for runtime in runtimes.into_iter().flatten() {
            runtime.shutdown().await;
        }
        resolver.shutdown_refresh().await;
        resolver.finish_shutdown();
        if report {
            emit_metrics(&metrics, run_id, started, "shutdown");
        }
        if let Ok(result) = drained {
            result?;
        }
        outcome
    }
}

async fn serve_plain(
    tcp: TcpListener,
    udp: Arc<udp::Socket>,
    mut ingress: crate::ingress::Ingress,
) -> Result<()> {
    const MAX_UDP_BATCH: usize = 32;
    let resolver = ingress.resolver.clone();
    let metrics = resolver.metrics().clone();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; protocol::MAX_MESSAGE];
    let mut reply_buf = Vec::with_capacity(protocol::MAX_UDP_PAYLOAD as usize);
    let mut udp_retry_at = None;
    let mut accepting = accept::Acceptor::new(&tcp);
    let mut next_rejection_log = tokio::time::Instant::now();
    let outcome: Result<()> = 'outer: loop {
        if *ingress.stop.borrow() {
            break Ok(());
        }
        tokio::select! {
            _ = ingress.stop.changed() => break Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => ingress.settle("plain DNS", result),
            accepted = accepting.accept() => {
                let (stream, peer) = match accepted { Ok(value) => value, Err(error) => break Err(error.into()) };
                let Some(permit) = ingress.admit_tcp_connection(peer.ip()) else {
                    continue;
                };
                let context = ingress.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    serve_tcp(stream, peer.ip(), context).await;
                });
            }
            received = async {
                if let Some(resume) = udp_retry_at {
                    tokio::time::sleep_until(resume).await;
                }
                udp.recv(&mut buffer).await
            } => {
                udp_retry_at = None;
                let mut next_packet = Some(received);
                for _ in 0..MAX_UDP_BATCH {
                    let packet = match next_packet.take() {
                        Some(packet) => packet,
                        None => match udp.try_recv(&mut buffer) {
                            Ok(udp::TryRecv::Packet(length, peer, source_address)) => {
                                Ok(Some((length, peer, source_address)))
                            }
                            Ok(udp::TryRecv::Truncated) => Ok(None),
                            Ok(udp::TryRecv::WouldBlock) => break,
                            Err(error) => Err(error),
                        },
                    };
                    let received = match packet {
                        Ok(value) => value,
                        Err(error) => match accept::recovery(&error) {
                            accept::Recovery::Retry => break,
                            accept::Recovery::Pause => {
                                accept::log_exhausted("DNS UDP receive", &error);
                                udp_retry_at =
                                    Some(tokio::time::Instant::now() + accept::EXHAUSTED_PAUSE);
                                break;
                            }
                            accept::Recovery::Fatal => break 'outer Err(error.into()),
                        },
                    };
                    metrics.inc(Counter::UdpReceived);
                    let Some((length, peer, source_address)) = received else {
                        metrics.inc(Counter::UdpDropped);
                        continue;
                    };
                    let Some((source, permit)) = ingress.admit_query_permits_borrowed(peer.ip())
                    else {
                        metrics.inc(Counter::UdpDropped);
                        let now = tokio::time::Instant::now();
                        if now >= next_rejection_log {
                            next_rejection_log = now + Duration::from_millis(10);
                            resolver.log_rejected(&buffer[..length], peer.ip(), "udp", None);
                        }
                        continue;
                    };
                    #[cfg(test)]
                    let panic_datagram = &buffer[..length] == tests::PANIC_DATAGRAM;
                    #[cfg(not(test))]
                    let panic_datagram = false;
                    if !panic_datagram
                        && let crate::resolver::SyncWireOutcome::Reply(delivery) = resolver
                            .try_resolve_wire_sync(&buffer[..length], peer.ip(), false, true, &mut reply_buf)
                    {
                        match udp.try_reply(&reply_buf, peer, &source_address) {
                            Ok(Some(_)) => delivery.delivered(),
                            Ok(None) => {
                                drop(permit);
                                if let Ok(owned) = ingress.queries.clone().try_acquire_owned() {
                                    delivery.defuse();
                                    let reply_bytes = reply_buf.clone();
                                    let socket = udp.clone();
                                    let resolver = resolver.clone();
                                    let io_timeout = ingress.io_timeout;
                                    tasks.spawn(async move {
                                        struct Pending<'a>(&'a Resolver, bool);
                                        impl Drop for Pending<'_> {
                                            fn drop(&mut self) {
                                                self.0.metrics().inc(if self.1 {
                                                    Counter::Completed
                                                } else {
                                                    Counter::Cancelled
                                                });
                                            }
                                        }
                                        let _permit = owned;
                                        let _source = source;
                                        let mut pending = Pending(&resolver, false);
                                        if matches!(
                                            timeout(
                                                io_timeout,
                                                socket.reply(&reply_bytes, peer, source_address),
                                            )
                                            .await,
                                            Ok(Ok(_))
                                        ) {
                                            pending.1 = true;
                                        }
                                    });
                                }
                            }
                            Err(_) => {}
                        }
                        continue;
                    }
                    drop(permit);
                    let Ok(owned) = ingress.queries.clone().try_acquire_owned() else {
                        drop(source);
                        metrics.inc(Counter::UdpDropped);
                        let now = tokio::time::Instant::now();
                        if now >= next_rejection_log {
                            next_rejection_log = now + Duration::from_millis(10);
                            resolver.log_rejected(&buffer[..length], peer.ip(), "udp", None);
                        }
                        continue;
                    };
                    let bytes = buffer[..length].to_vec();
                    let socket = udp.clone();
                    let resolver = resolver.clone();
                    let io_timeout = ingress.io_timeout;
                    tasks.spawn(async move {
                        let _permit = owned;
                        let _source = source;
                        #[cfg(test)]
                        if bytes == tests::PANIC_DATAGRAM {
                            panic!("test query task panic");
                        }
                        let (reply, delivery) =
                            resolver.resolve_for_delivery(&bytes, peer.ip(), "udp").await;
                        if let Some(reply) = reply
                            && let Ok(bytes) = protocol::encode_udp(&reply.message, reply.udp_limit)
                        {
                            let sent = match socket.try_reply(&bytes, peer, &source_address) {
                                Ok(Some(_)) => true,
                                Ok(None) => matches!(
                                    timeout(io_timeout, socket.reply(&bytes, peer, source_address))
                                        .await,
                                    Ok(Ok(_))
                                ),
                                Err(_) => false,
                            };
                            if sent {
                                delivery.delivered();
                            }
                        }
                    });
                }
            }
        }
    };
    drop(tcp);
    ingress
        .drain(&mut tasks, ForcedShutdown::ListenerDrain)
        .await;
    outcome
}

fn emit_metrics(metrics: &Metrics, run_id: u64, started: std::time::Instant, reason: &str) {
    eprintln!(
        "{}",
        serde_json::json!({
            "event": "parins_metrics", "entry_point": "server", "run_id": run_id,
            "reason": reason, "uptime_secs": started.elapsed().as_secs(), "metrics": metrics.snapshot()
        })
    );
}

async fn serve_tcp(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    peer: std::net::IpAddr,
    mut ingress: crate::ingress::Ingress,
) {
    let resolver = &ingress.resolver;
    let io_timeout = ingress.io_timeout;
    loop {
        let frame = tokio::select! {
            biased;
            _ = ingress.stop.changed() => return,
            result = timeout(io_timeout, tcp::read_frame(&mut stream)) => result,
        };
        let Ok(Ok(bytes)) = frame else { return };
        resolver.metrics().inc(Counter::TcpReceived);
        let (response_bytes, delivery) = match ingress.admit_query_permits_borrowed(peer) {
            Some((_source, _permit)) => {
                let (bytes, delivery) = resolver
                    .resolve_wire_for_delivery(&bytes, peer, "tcp", false)
                    .await;
                (bytes, Some(delivery))
            }
            None => {
                resolver.metrics().inc(Counter::TcpRejected);
                let reply = crate::ingress::rejected_response(&bytes).map(|(reply, _)| reply);
                let delivery = resolver.rejected_for_delivery(&bytes, peer, "tcp", reply.as_ref());
                let encoded = reply.and_then(|reply| {
                    protocol::encode_hop(&reply, false, false, 468, protocol::MAX_MESSAGE).ok()
                });
                (encoded, Some(delivery))
            }
        };
        let Some(bytes) = response_bytes else { return };
        if !matches!(
            timeout(io_timeout, tcp::write_frame(&mut stream, &bytes)).await,
            Ok(Ok(()))
        ) {
            return;
        }
        if let Some(delivery) = delivery {
            delivery.delivered();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_health::State;

    pub(super) const PANIC_DATAGRAM: &[u8] = b"parins-panic";

    #[tokio::test]
    async fn tcp_counts_and_logs_only_after_the_frame_is_written() {
        use hickory_proto::{
            op::Query,
            rr::{Name, RecordType},
        };
        use tokio::io::AsyncWriteExt;

        for (admitted, delivered, source_rejected) in [
            (true, true, false),
            (true, false, false),
            (false, true, false),
            (false, false, false),
            (false, true, true),
            (false, false, true),
        ] {
            let mut config = Config::parse(include_str!("../parins.example.toml")).unwrap();
            config.query_log.enabled = true;
            config.filter = toml::from_str("enabled=true\nblock_exact=['delivery.test']").unwrap();
            let services = crate::runtime_services::RuntimeServices::ephemeral(
                crate::storage::RuntimeSettings::from_config(&config),
            );
            let resolver = Arc::new(Resolver::with_services(&config, services.clone()).unwrap());
            let metrics = resolver.metrics().clone();
            let (_stop, stopped) = watch::channel(false);
            let source_limits = Arc::new(crate::limits::Limiter::new(&crate::limits::Settings {
                enabled: source_rejected,
                max_inflight: 1,
                ..Default::default()
            }));
            let peer = "127.0.0.1".parse().unwrap();
            let _source = source_rejected.then(|| source_limits.try_query(peer).unwrap());
            let queries = Arc::new(Semaphore::new(usize::from(admitted || source_rejected)));
            let ingress = crate::ingress::Ingress {
                resolver,
                queries: queries.clone(),
                connections: Arc::new(Semaphore::new(1)),
                source_limits,
                stop: stopped,
                io_timeout: Duration::from_secs(5),
                shutdown_grace: Duration::from_millis(100),
                max_streams: 1,
            };
            let (mut client, server) = tokio::io::duplex(1);
            let task = tokio::spawn(serve_tcp(server, peer, ingress));
            let mut query = hickory_proto::op::Message::new(
                7,
                hickory_proto::op::MessageType::Query,
                hickory_proto::op::OpCode::Query,
            );
            query.add_query(Query::query(
                Name::from_ascii("delivery.test.").unwrap(),
                RecordType::A,
            ));
            let bytes = query.to_vec().unwrap();
            client
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .await
                .unwrap();
            client.write_all(&bytes).await.unwrap();
            timeout(Duration::from_secs(2), async {
                while metrics.snapshot().counters[if admitted {
                    "responses_noerror"
                } else {
                    "tcp_rejected"
                }] == 0
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            if source_rejected {
                assert_eq!(metrics.snapshot().counters["source_queries_rejected"], 1);
                assert!(queries.try_acquire().is_ok());
            }
            assert_eq!(metrics.snapshot().counters["completed"], 0);
            services.storage.flush().await.unwrap();
            assert!(
                services
                    .storage
                    .list_logs(Default::default())
                    .await
                    .unwrap()
                    .entries
                    .is_empty()
            );
            if delivered {
                let bytes = timeout(Duration::from_secs(2), tcp::read_frame(&mut client))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(protocol::decode(&bytes).unwrap().id, 7);
            }
            drop(client);
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap();
            let counters = metrics.snapshot().counters;
            assert_eq!(counters["requests"], u64::from(admitted));
            assert_eq!(counters["completed"], u64::from(admitted && delivered));
            assert_eq!(counters["cancelled"], u64::from(admitted && !delivered));
            services.storage.flush().await.unwrap();
            let page = services
                .storage
                .list_logs(Default::default())
                .await
                .unwrap();
            assert_eq!(page.entries.len(), 1);
            assert_eq!(
                page.entries[0].cache,
                if !delivered {
                    "cancelled"
                } else if admitted {
                    "blocked"
                } else {
                    "error"
                }
            );
            assert_eq!(page.entries[0].name, "delivery.test.");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn transient_udp_receive_error_preserves_plain_tcp_listener() {
        let mut config = Config::parse(include_str!("../parins.example.toml")).unwrap();
        config.listen = "127.0.0.1:0".parse().unwrap();
        let server = Server::bind(config).await.unwrap();
        let address = server.local_addr();
        let Some(Bound::Dns(_, udp)) = &server.slots[0].bound else {
            panic!("plain DNS sockets required");
        };
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_address = peer.local_addr().unwrap();
        udp.socket().connect(peer_address).await.unwrap();
        drop(peer);
        udp.socket().send(b"probe").await.unwrap();
        timeout(
            Duration::from_secs(2),
            udp.socket()
                .ready(tokio::io::Interest::READABLE | tokio::io::Interest::ERROR),
        )
        .await
        .unwrap()
        .unwrap();

        let listeners = server.listeners();
        let metrics = server.metrics().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(server.run(async {
            let _ = stopped.await;
        }));
        let peer = tokio::net::UdpSocket::bind(peer_address).await.unwrap();
        let empty_query = [0; 12];
        peer.send_to(&empty_query, address).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while metrics.snapshot().counters["udp_received"] == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        tcp::write_frame(&mut client, &empty_query).await.unwrap();
        let reply = timeout(Duration::from_secs(2), tcp::read_frame(&mut client))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            protocol::decode(&reply).unwrap().response_code,
            hickory_proto::op::ResponseCode::FormErr
        );
        assert_eq!(listeners.snapshot()[0].failures, 0);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_panicking_query_task_leaves_the_plain_listener_serving() {
        use hickory_proto::{
            op::{Message, MessageType, OpCode, Query},
            rr::{Name, RecordType},
        };
        let config = Config::parse(
            "listen='127.0.0.1:0'\nquery_timeout_ms=200\ntcp_io_timeout_ms=500\nshutdown_grace_ms=200\nmax_inflight=16\nmax_tcp_connections=8\n[upstreams]\nservers=['127.0.0.1:9']\n",
        )
        .unwrap();
        let services = crate::runtime_services::RuntimeServices::ephemeral(
            crate::storage::RuntimeSettings::from_config(&config),
        );
        let server = Server::bind_with_services(config, None, services)
            .await
            .unwrap();
        let address = server.local_addr();
        let metrics = server.metrics().clone();
        let listeners = server.listeners();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.run(async {
            let _ = stopped.await;
        }));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(PANIC_DATAGRAM, address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("panic.test.").unwrap(),
            RecordType::A,
        ));
        client
            .send_to(&query.to_vec().unwrap(), address)
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("plain listener answers after a task panic")
            .unwrap();
        assert_eq!(Message::from_vec(&buffer[..length]).unwrap().metadata.id, 7);
        let panics = metrics
            .diagnostics()
            .find(|(name, _, _)| *name == "query_task_panics")
            .unwrap()
            .2;
        assert_eq!(panics, 1);
        let dns = listeners
            .snapshot()
            .into_iter()
            .find(|l| l.kind == ListenerKind::Dns)
            .unwrap();
        assert_eq!(dns.state, ListenerState::Running);
        assert_eq!(dns.failures, 0);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn a_new_outage_logs_again_while_repeats_within_one_outage_are_limited() {
        let mut listener = ListenerStatus {
            kind: ListenerKind::Dot,
            address: "127.0.0.1:853".parse().unwrap(),
            state: ListenerState::Running,
            error: None,
            in_use: false,
            failures: 0,
            logged: FailureLog::default(),
            recovery_logged: None,
        };
        assert!(listener.record_failure("address in use", 1));
        assert!(!listener.record_failure("address in use", 2));
        listener.recovery_logged = Some(std::time::Instant::now());
        assert!(listener.record_failure("address in use", 1));
        assert!(listener.recovery_logged.is_none());
    }

    #[tokio::test]
    async fn an_exiting_listener_is_retried_alone_and_stop_cancels_its_retry() {
        let mut config = Config::parse(
            "listen='127.0.0.1:0'\nquery_timeout_ms=200\ntcp_io_timeout_ms=500\nshutdown_grace_ms=200\nmax_inflight=16\nmax_tcp_connections=8\n[upstreams]\nservers=['127.0.0.1:9']\n",
        )
        .unwrap();
        config.admin_listen = Some("0.0.0.0:0".parse().unwrap());
        let services = crate::runtime_services::RuntimeServices::ephemeral(
            crate::storage::RuntimeSettings::from_config(&config),
        );
        let server = Server::bind_with_services(config, None, services.clone())
            .await
            .unwrap();
        let address = server.local_addr();
        let resolver = server.resolver().clone();
        let listeners = server.listeners();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.run(async {
            let _ = stopped.await;
        }));
        let degraded = tokio::time::timeout(Duration::from_secs(2), async {
            while services.health.snapshot().state != State::Degraded {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(degraded.is_ok());
        let snapshot = listeners.snapshot();
        let admin = snapshot
            .iter()
            .find(|l| l.kind == ListenerKind::Admin)
            .unwrap();
        assert_eq!(admin.state, ListenerState::Retrying);
        assert!(admin.error.as_deref().unwrap().contains("loopback"));
        let dns = snapshot
            .iter()
            .find(|l| l.kind == ListenerKind::Dns)
            .unwrap();
        assert_eq!(dns.state, ListenerState::Running);
        assert_eq!(resolver.forced_shutdown(), None);
        let failures = |listeners: &Listeners| {
            listeners
                .snapshot()
                .into_iter()
                .find(|l| l.kind == ListenerKind::Admin)
                .unwrap()
                .failures
        };
        assert_eq!(failures(&listeners), 1);
        let grew = tokio::time::timeout(Duration::from_secs(8), async {
            while failures(&listeners) < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(grew.is_ok());
        let started = std::time::Instant::now();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(resolver.forced_shutdown(), None);
        let rebound = TcpListener::bind(address).await;
        assert!(rebound.is_ok(), "DNS port released on stop");
    }
}
