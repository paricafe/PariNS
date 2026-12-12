//! Fixed-cardinality process metrics.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use serde::{Deserialize, Serialize};

use crate::striped::STRIPES;

const BOUNDS: [u64; 8] = [
    1_000, 5_000, 10_000, 50_000, 100_000, 500_000, 1_000_000, 5_000_000,
];
macro_rules! named_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($variant:ident => $label:expr),* $(,)? }) => {
        $(#[$meta])*
        $vis enum $name { $($variant),* }
        const NAMES: &[&str] = &[$($label),*];
    };
}
pub(crate) use named_enum;

named_enum! {
    #[derive(Clone, Copy, Debug)]
    pub enum Counter {
        Requests => "requests",
        Completed => "completed",
        Cancelled => "cancelled",
        CacheHits => "cache_hits",
        CacheMisses => "cache_misses",
        QueryBlocked => "query_blocked",
        ResponseBlocked => "response_blocked",
        UpstreamOperations => "upstream_operations",
        UpstreamFailures => "upstream_failures",
        UpstreamTimeouts => "upstream_timeouts",
        EcsRetries => "ecs_retries",
        FlightLeaders => "flight_leaders",
        FlightJoined => "flight_joined",
        FlightRejected => "flight_rejected",
        FlightBypassed => "flight_bypassed",
        UdpReceived => "udp_received",
        TcpReceived => "tcp_received",
        UdpDropped => "udp_dropped",
        TcpRejected => "tcp_rejected",
        ConnectionsRejected => "connections_rejected",
        ResponsesNoerror => "responses_noerror",
        ResponsesServfail => "responses_servfail",
        ResponsesRefused => "responses_refused",
        ResponsesNxdomain => "responses_nxdomain",
        ResponsesOther => "responses_other",
        Dropped => "dropped",
        EncryptedReceived => "encrypted_received",
        EncryptedRejected => "encrypted_rejected",
        SourceQueriesRejected => "source_queries_rejected",
        SourceConnectionsRejected => "source_connections_rejected",
        SourceTableFull => "source_table_full",
        CacheLookupFresh => "cache_lookup_fresh",
        CacheLookupStale => "cache_lookup_stale",
        CacheLookupMiss => "cache_lookup_miss",
        CacheLookupBypass => "cache_lookup_bypass",
        CacheLookupDisabled => "cache_lookup_disabled",
        CacheStoreAdmitted => "cache_store_admitted",
        CacheStoreReplaced => "cache_store_replaced",
        CacheStoreSkipped => "cache_store_skipped",
        CacheStoreSupersededOnly => "cache_store_superseded_only",
        CacheReasonUnsupportedQuery => "cache_reason_unsupported_query",
        CacheReasonUnsupportedEdns => "cache_reason_unsupported_edns",
        CacheReasonEcsUnusable => "cache_reason_ecs_unusable",
        CacheReasonTtlZero => "cache_reason_ttl_zero",
        CacheReasonNegativeWithoutSoa => "cache_reason_negative_without_soa",
        CacheReasonUncacheableResponse => "cache_reason_uncacheable_response",
        CacheReasonPolicyDisabled => "cache_reason_policy_disabled",
        CacheReasonCapacity => "cache_reason_capacity",
        CacheReasonVariantLimit => "cache_reason_variant_limit",
        CacheReasonEpochChanged => "cache_reason_epoch_changed",
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Diagnostic {
    QueryTaskPanics,
    DohHandshakeFailures,
    DohHandshakeTimeouts,
    DohAlpnMismatches,
}

const DIAGNOSTICS: [(&str, &str); 4] = [
    (
        "query_task_panics",
        "Plain and encrypted DNS query and connection tasks that panicked.",
    ),
    ("doh_tls_handshake_failures", "Failed DoH TLS handshakes."),
    (
        "doh_tls_handshake_timeouts",
        "DoH TLS handshakes that exceeded the I/O timeout.",
    ),
    (
        "doh_alpn_mismatches",
        "DoH TLS connections that did not select h2.",
    ),
];

#[derive(Clone, Copy, Debug)]
pub enum Timer {
    Request,
    Upstream,
}

#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; 9],
    sum_micros: AtomicU64,
}

impl Histogram {
    #[inline]
    fn observe(&self, micros: u64) {
        let index = BOUNDS.partition_point(|bound| *bound < micros);
        self.sum_micros.fetch_add(micros, Relaxed);
        self.buckets[index].fetch_add(1, Relaxed);
    }

    #[cfg(test)]
    fn snapshot(&self) -> HistogramSnapshot {
        let mut count = 0;
        let buckets = std::array::from_fn(|index| {
            count += self.buckets[index].load(Relaxed);
            Bucket {
                upper_bound_micros: BOUNDS.get(index).copied(),
                count,
            }
        });
        HistogramSnapshot {
            buckets,
            count,
            sum_micros: self.sum_micros.load(Relaxed),
        }
    }
}

#[repr(align(128))]
struct MetricStripe {
    counters: [AtomicU64; NAMES.len()],
    upstream_attempts: [AtomicU64; crate::upstreams::diagnostics::Outcome::NAMES.len()],
    upstream_reasons: [AtomicU64; crate::upstreams::diagnostics::Reason::NAMES.len()],
    latency: [Histogram; 2],
}

impl Default for MetricStripe {
    fn default() -> Self {
        Self {
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
            upstream_attempts: Default::default(),
            upstream_reasons: Default::default(),
            latency: Default::default(),
        }
    }
}

pub struct Metrics {
    pub quic: crate::quic::diagnostics::Counters,
    stripes: Box<[MetricStripe; STRIPES]>,
    inflight: [AtomicU64; 2],
    diagnostics: [AtomicU64; DIAGNOSTICS.len()],
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            quic: Default::default(),
            stripes: Box::new(std::array::from_fn(|_| MetricStripe::default())),
            inflight: Default::default(),
            diagnostics: Default::default(),
        }
    }
}

impl Metrics {
    #[inline]
    fn stripe(&self) -> &MetricStripe {
        &self.stripes[crate::striped::thread_slot()]
    }

    pub fn record_upstream_attempt(&self, attempt: &crate::upstreams::diagnostics::AttemptRecord) {
        let stripe = self.stripe();
        stripe.upstream_attempts[attempt.outcome as usize].fetch_add(1, Relaxed);
        if let Some(reason) = attempt.reason {
            stripe.upstream_reasons[reason as usize].fetch_add(1, Relaxed);
        }
    }

    fn upstream_counters(&self) -> impl Iterator<Item = (String, u64)> + '_ {
        use crate::upstreams::diagnostics::{Outcome, Reason};
        Outcome::NAMES
            .iter()
            .copied()
            .enumerate()
            .map(|(idx, name)| {
                let total: u64 = self
                    .stripes
                    .iter()
                    .map(|s| s.upstream_attempts[idx].load(Relaxed))
                    .sum();
                (format!("upstream_attempt_{name}"), total)
            })
            .chain(
                Reason::NAMES
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(idx, name)| {
                        let total: u64 = self
                            .stripes
                            .iter()
                            .map(|s| s.upstream_reasons[idx].load(Relaxed))
                            .sum();
                        (format!("upstream_attempt_reason_{name}"), total)
                    }),
            )
    }

    pub fn record_cache_lookup(&self, decision: crate::cache::LookupDecision) {
        use crate::cache::LookupOutcome;
        self.inc(match decision.outcome {
            LookupOutcome::Fresh => Counter::CacheLookupFresh,
            LookupOutcome::Stale => Counter::CacheLookupStale,
            LookupOutcome::Miss => Counter::CacheLookupMiss,
            LookupOutcome::Bypass => Counter::CacheLookupBypass,
            LookupOutcome::Disabled => Counter::CacheLookupDisabled,
        });
        if let Some(reason) = decision.reason {
            self.record_cache_reason(reason);
        }
    }

    pub fn record_cache_store(&self, decision: crate::cache::StoreDecision) {
        use crate::cache::StoreOutcome;
        self.inc(match decision.outcome {
            StoreOutcome::Admitted => Counter::CacheStoreAdmitted,
            StoreOutcome::Replaced => Counter::CacheStoreReplaced,
            StoreOutcome::Skipped => Counter::CacheStoreSkipped,
            StoreOutcome::SupersededOnly => Counter::CacheStoreSupersededOnly,
        });
        if let Some(reason) = decision.reason {
            self.record_cache_reason(reason);
        }
    }

    fn record_cache_reason(&self, reason: crate::cache::DecisionReason) {
        use crate::cache::DecisionReason;
        self.inc(match reason {
            DecisionReason::UnsupportedQuery => Counter::CacheReasonUnsupportedQuery,
            DecisionReason::UnsupportedEdns => Counter::CacheReasonUnsupportedEdns,
            DecisionReason::EcsUnusable => Counter::CacheReasonEcsUnusable,
            DecisionReason::TtlZero => Counter::CacheReasonTtlZero,
            DecisionReason::NegativeWithoutSoa => Counter::CacheReasonNegativeWithoutSoa,
            DecisionReason::UncacheableResponse => Counter::CacheReasonUncacheableResponse,
            DecisionReason::PolicyDisabled => Counter::CacheReasonPolicyDisabled,
            DecisionReason::Capacity => Counter::CacheReasonCapacity,
            DecisionReason::VariantLimit => Counter::CacheReasonVariantLimit,
            DecisionReason::EpochChanged => Counter::CacheReasonEpochChanged,
        });
    }

    #[inline]
    pub fn inc(&self, counter: Counter) {
        self.stripe().counters[counter as usize].fetch_add(1, Relaxed);
    }

    #[inline]
    pub(crate) fn record_fast_wire_hit(&self, rcode_counter: Counter) {
        let stripe = self.stripe();
        stripe.counters[Counter::CacheLookupFresh as usize].fetch_add(1, Relaxed);
        stripe.counters[Counter::CacheHits as usize].fetch_add(1, Relaxed);
        stripe.counters[rcode_counter as usize].fetch_add(1, Relaxed);
    }

    pub fn record(&self, diagnostic: Diagnostic) {
        self.diagnostics[diagnostic as usize].fetch_add(1, Relaxed);
    }

    pub fn diagnostics(&self) -> impl Iterator<Item = (&'static str, &'static str, u64)> + '_ {
        DIAGNOSTICS
            .into_iter()
            .zip(&self.diagnostics)
            .map(|((name, help), value)| (name, help, value.load(Relaxed)))
    }

    pub fn track(&self, timer: Timer) -> Guard<'_> {
        let started = Instant::now();
        let stripe = self.stripe();
        stripe.counters[match timer {
            Timer::Request => Counter::Requests,
            Timer::Upstream => Counter::UpstreamOperations,
        } as usize]
            .fetch_add(1, Relaxed);
        self.inflight[timer as usize].fetch_add(1, Relaxed);
        Guard {
            metrics: GuardMetrics::Borrowed(self),
            timer,
            started,
            end: End::Cancelled,
        }
    }

    fn latency_snapshot(&self, timer: Timer) -> HistogramSnapshot {
        let mut count = 0;
        let buckets = std::array::from_fn(|index| {
            let bucket_count: u64 = self
                .stripes
                .iter()
                .map(|s| s.latency[timer as usize].buckets[index].load(Relaxed))
                .sum();
            count += bucket_count;
            Bucket {
                upper_bound_micros: BOUNDS.get(index).copied(),
                count,
            }
        });
        let sum_micros = self
            .stripes
            .iter()
            .map(|s| s.latency[timer as usize].sum_micros.load(Relaxed))
            .sum();
        HistogramSnapshot {
            buckets,
            count,
            sum_micros,
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            counters: NAMES
                .iter()
                .copied()
                .enumerate()
                .map(|(idx, name)| {
                    let total: u64 = self
                        .stripes
                        .iter()
                        .map(|s| s.counters[idx].load(Relaxed))
                        .sum();
                    (name.to_owned(), total)
                })
                .chain(self.quic.counters())
                .chain(self.upstream_counters())
                .collect(),
            request_inflight: self.inflight[Timer::Request as usize].load(Relaxed),
            upstream_inflight: self.inflight[Timer::Upstream as usize].load(Relaxed),
            request_latency: self.latency_snapshot(Timer::Request),
            upstream_latency: self.latency_snapshot(Timer::Upstream),
        }
    }
}

enum GuardMetrics<'a> {
    Borrowed(&'a Metrics),
    Owned(Arc<Metrics>),
    Transferred,
}

pub struct Guard<'a> {
    metrics: GuardMetrics<'a>,
    timer: Timer,
    started: Instant,
    end: End,
}

#[derive(Clone, Copy)]
enum End {
    Cancelled,
    Completed,
    Deferred,
}

impl Guard<'_> {
    pub(crate) fn into_owned(mut self, metrics: &Arc<Metrics>) -> Guard<'static> {
        debug_assert!(
            matches!(self.metrics, GuardMetrics::Borrowed(m) if std::ptr::eq(m, metrics.as_ref()))
        );
        self.metrics = GuardMetrics::Transferred;
        Guard {
            metrics: GuardMetrics::Owned(metrics.clone()),
            timer: self.timer,
            started: self.started,
            end: self.end,
        }
    }

    pub fn complete(&mut self) {
        self.end = End::Completed;
    }

    pub fn defer(&mut self) {
        self.end = End::Deferred;
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let metrics = match &self.metrics {
            GuardMetrics::Borrowed(metrics) => *metrics,
            GuardMetrics::Owned(metrics) => metrics.as_ref(),
            GuardMetrics::Transferred => return,
        };
        let micros = self.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let stripe = metrics.stripe();
        stripe.latency[self.timer as usize].observe(micros);
        if matches!(self.timer, Timer::Request) {
            match self.end {
                End::Cancelled => {
                    stripe.counters[Counter::Cancelled as usize].fetch_add(1, Relaxed);
                }
                End::Completed => {
                    stripe.counters[Counter::Completed as usize].fetch_add(1, Relaxed);
                }
                End::Deferred => {}
            }
        }
        metrics.inflight[self.timer as usize].fetch_sub(1, Relaxed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub counters: BTreeMap<String, u64>,
    pub request_inflight: u64,
    pub upstream_inflight: u64,
    pub request_latency: HistogramSnapshot,
    pub upstream_latency: HistogramSnapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistogramSnapshot {
    pub buckets: [Bucket; 9],
    pub count: u64,
    pub sum_micros: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bucket {
    pub upper_bound_micros: Option<u64>,
    pub count: u64,
}

impl Snapshot {
    pub fn delta(&self, previous: &Self) -> Self {
        let mut result = self.clone();
        for (name, value) in &mut result.counters {
            *value = value.saturating_sub(previous.counters.get(name).copied().unwrap_or(0));
        }
        result.request_inflight = 0;
        result.upstream_inflight = 0;
        result.request_latency = self.request_latency.delta(&previous.request_latency);
        result.upstream_latency = self.upstream_latency.delta(&previous.upstream_latency);
        result
    }

    pub fn plus(&self, other: &Self) -> Self {
        let mut result = self.clone();
        for (name, value) in &other.counters {
            let target = result.counters.entry(name.clone()).or_default();
            *target = target.saturating_add(*value);
        }
        result.request_inflight = 0;
        result.upstream_inflight = 0;
        result.request_latency = self.request_latency.plus(&other.request_latency);
        result.upstream_latency = self.upstream_latency.plus(&other.upstream_latency);
        result
    }

    pub fn regressed(&self, previous: &Self) -> bool {
        self.counters
            .iter()
            .any(|(name, value)| *value < previous.counters.get(name).copied().unwrap_or(0))
            || self.request_latency.count < previous.request_latency.count
            || self.request_latency.sum_micros < previous.request_latency.sum_micros
            || self.upstream_latency.count < previous.upstream_latency.count
            || self.upstream_latency.sum_micros < previous.upstream_latency.sum_micros
    }
}

impl HistogramSnapshot {
    fn delta(&self, previous: &Self) -> Self {
        Self {
            buckets: std::array::from_fn(|i| Bucket {
                upper_bound_micros: self.buckets[i].upper_bound_micros,
                count: self.buckets[i]
                    .count
                    .saturating_sub(previous.buckets[i].count),
            }),
            count: self.count.saturating_sub(previous.count),
            sum_micros: self.sum_micros.saturating_sub(previous.sum_micros),
        }
    }
    fn plus(&self, other: &Self) -> Self {
        Self {
            buckets: std::array::from_fn(|i| Bucket {
                upper_bound_micros: self.buckets[i].upper_bound_micros,
                count: self.buckets[i].count.saturating_add(other.buckets[i].count),
            }),
            count: self.count.saturating_add(other.count),
            sum_micros: self.sum_micros.saturating_add(other.sum_micros),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_start_at_zero_and_increment_independently() {
        let metrics = Metrics::default();
        assert_eq!(
            metrics.snapshot().counters.len(),
            NAMES.len() + metrics.quic.counters().len() + 13
        );
        assert!(
            metrics
                .snapshot()
                .counters
                .values()
                .all(|value| *value == 0)
        );
        metrics.inc(Counter::CacheHits);
        metrics.inc(Counter::CacheHits);
        metrics.inc(Counter::ConnectionsRejected);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.counters["cache_hits"], 2);
        assert_eq!(snapshot.counters["cache_misses"], 0);
        assert_eq!(snapshot.counters["connections_rejected"], 1);
    }

    #[test]
    fn transferring_a_request_and_dropping_on_another_thread_counts_once() {
        let metrics = Arc::new(Metrics::default());
        let request = metrics.track(Timer::Request).into_owned(&metrics);
        let upstream = metrics.track(Timer::Upstream);
        let active = metrics.snapshot();
        assert_eq!((active.request_inflight, active.upstream_inflight), (1, 1));
        assert_eq!(active.request_latency.count, 0);
        std::thread::scope(|s| {
            s.spawn(move || drop((request, upstream)));
        });
        let done = metrics.snapshot();
        assert_eq!((done.request_inflight, done.upstream_inflight), (0, 0));
        assert_eq!(done.request_latency.count, 1);
        assert_eq!(done.upstream_latency.count, 1);
        assert_eq!(done.counters["requests"], 1);
        assert_eq!(done.counters["cancelled"], 1);
    }

    #[test]
    fn guards_account_for_completion_cancellation_and_inflight() {
        let metrics = Metrics::default();
        let mut completed = metrics.track(Timer::Request);
        let cancelled = metrics.track(Timer::Request);
        let mut deferred = metrics.track(Timer::Request);
        let upstream = metrics.track(Timer::Upstream);
        assert_eq!(metrics.snapshot().request_inflight, 3);
        assert_eq!(metrics.snapshot().upstream_inflight, 1);
        completed.complete();
        completed.complete();
        deferred.defer();
        drop((completed, cancelled, deferred, upstream));
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.counters["requests"], 3);
        assert_eq!(snapshot.counters["completed"], 1);
        assert_eq!(snapshot.counters["cancelled"], 1);
        assert_eq!(snapshot.counters["upstream_operations"], 1);
        assert_eq!(snapshot.request_inflight, 0);
        assert_eq!(snapshot.upstream_inflight, 0);
        assert_eq!(snapshot.request_latency.count, 3);
        assert_eq!(snapshot.upstream_latency.count, 1);
    }

    #[test]
    fn histogram_boundaries_are_inclusive_and_cumulative() {
        let histogram = Histogram::default();
        let observations = [0, 1_000, 1_001, 5_000_000, 5_000_001];
        for micros in observations {
            histogram.observe(micros);
        }
        let snapshot = histogram.snapshot();
        assert_eq!(
            snapshot.buckets.each_ref().map(|bucket| bucket.count),
            [2, 3, 3, 3, 3, 3, 3, 4, 5]
        );
        assert_eq!(snapshot.count, 5);
        assert_eq!(snapshot.sum_micros, observations.into_iter().sum::<u64>());
        assert_eq!(snapshot.buckets[0].upper_bound_micros, Some(1_000));
        assert_eq!(snapshot.buckets[8].upper_bound_micros, None);
    }
}
