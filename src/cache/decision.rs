//! Fixed-cardinality cache decisions, shared by diagnostics and caller traces.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub(super) enum EvictionReason {
    #[serde(rename = "entry_limit")]
    Entries,
    #[serde(rename = "byte_limit")]
    Bytes,
    #[serde(rename = "entry_and_byte_limit")]
    EntriesAndBytes,
    #[serde(rename = "variant_limit")]
    Variants,
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub(super) enum EvictionState {
    Fresh,
    Retained,
    Expired,
}

#[derive(Default)]
pub(super) struct Evictions([[u64; 3]; 4]);

#[derive(Serialize)]
pub(super) struct EvictionSnapshot {
    reason: EvictionReason,
    fresh: u64,
    retained: u64,
    expired: u64,
}

impl Evictions {
    pub fn record(&mut self, reason: EvictionReason, state: EvictionState) {
        self.0[reason as usize][state as usize] += 1;
    }

    pub fn snapshot(&self) -> [EvictionSnapshot; 4] {
        [
            EvictionReason::Entries,
            EvictionReason::Bytes,
            EvictionReason::EntriesAndBytes,
            EvictionReason::Variants,
        ]
        .map(|reason| {
            let [fresh, retained, expired] = self.0[reason as usize];
            EvictionSnapshot {
                reason,
                fresh,
                retained,
                expired,
            }
        })
    }
}

#[derive(Serialize)]
pub(super) struct PartitionSnapshot {
    pub entries: usize,
    pub max_entries: usize,
    pub bytes: usize,
    pub max_bytes: usize,
    pub evictions: [EvictionSnapshot; 4],
}

#[derive(Serialize)]
pub(super) struct ShardSnapshot {
    pub shard: usize,
    pub positive: PartitionSnapshot,
    pub negative: PartitionSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum DecisionReason {
    UnsupportedQuery,
    UnsupportedEdns,
    EcsUnusable,
    TtlZero,
    NegativeWithoutSoa,
    UncacheableResponse,
    PolicyDisabled,
    Capacity,
    VariantLimit,
    EpochChanged,
}

const REASONS: [DecisionReason; 10] = [
    DecisionReason::UnsupportedQuery,
    DecisionReason::UnsupportedEdns,
    DecisionReason::EcsUnusable,
    DecisionReason::TtlZero,
    DecisionReason::NegativeWithoutSoa,
    DecisionReason::UncacheableResponse,
    DecisionReason::PolicyDisabled,
    DecisionReason::Capacity,
    DecisionReason::VariantLimit,
    DecisionReason::EpochChanged,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum LookupOutcome {
    Fresh,
    Stale,
    Miss,
    Bypass,
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupDecision {
    pub outcome: LookupOutcome,
    pub reason: Option<DecisionReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum StoreOutcome {
    Admitted,
    Replaced,
    Skipped,
    SupersededOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreDecision {
    pub outcome: StoreOutcome,
    pub reason: Option<DecisionReason>,
}

impl StoreDecision {
    pub fn admitted(self) -> bool {
        matches!(
            self.outcome,
            StoreOutcome::Admitted | StoreOutcome::Replaced
        )
    }
    pub fn skipped(reason: DecisionReason) -> Self {
        Self {
            outcome: StoreOutcome::Skipped,
            reason: Some(reason),
        }
    }
    pub(super) fn rejected(reason: DecisionReason, superseded: bool) -> Self {
        Self {
            outcome: if superseded {
                StoreOutcome::SupersededOnly
            } else {
                StoreOutcome::Skipped
            },
            reason: Some(reason),
        }
    }
}

pub struct LookupResult {
    pub hit: Option<super::Hit>,
    pub decision: LookupDecision,
}

impl LookupResult {
    pub(super) fn empty(outcome: LookupOutcome, reason: Option<DecisionReason>) -> Self {
        Self {
            hit: None,
            decision: LookupDecision { outcome, reason },
        }
    }
}

#[derive(Default)]
#[repr(align(128))]
struct DiagnosticStripe {
    lookup: [AtomicU64; 5],
    store: [AtomicU64; 4],
    lookup_reasons: [AtomicU64; 10],
    store_reasons: [AtomicU64; 10],
}

pub(super) struct Diagnostics {
    since_ms: u64,
    stripes: Box<[DiagnosticStripe; crate::striped::STRIPES]>,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            since_ms: crate::clock::unix_ms(),
            stripes: Box::new(std::array::from_fn(|_| DiagnosticStripe::default())),
        }
    }
}

impl Diagnostics {
    #[inline]
    pub(super) fn lookup(&self, decision: LookupDecision) {
        let stripe = &self.stripes[crate::striped::thread_slot()];
        stripe.lookup[decision.outcome as usize].fetch_add(1, Ordering::Relaxed);
        if let Some(reason) = decision.reason {
            stripe.lookup_reasons[reason as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn store(&self, decision: StoreDecision) {
        let stripe = &self.stripes[crate::striped::thread_slot()];
        stripe.store[decision.outcome as usize].fetch_add(1, Ordering::Relaxed);
        if let Some(reason) = decision.reason {
            stripe.store_reasons[reason as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn snapshot(&self) -> Value {
        let sum_lookup = |index: usize| -> u64 {
            self.stripes
                .iter()
                .map(|s| s.lookup[index].load(Ordering::Relaxed))
                .sum()
        };
        let sum_store = |index: usize| -> u64 {
            self.stripes
                .iter()
                .map(|s| s.store[index].load(Ordering::Relaxed))
                .sum()
        };
        let reasons = |select: fn(&DiagnosticStripe) -> &[AtomicU64; 10]| -> Value {
            REASONS
                .iter()
                .map(|reason| {
                    let count: u64 = self
                        .stripes
                        .iter()
                        .map(|s| select(s)[*reason as usize].load(Ordering::Relaxed))
                        .sum();
                    (
                        serde_json::to_value(reason)
                            .unwrap()
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        json!(count),
                    )
                })
                .collect()
        };
        json!({
            "scope": "cache_generation",
            "since_ms": self.since_ms,
            "lookup": {
                "fresh": sum_lookup(0),
                "stale": sum_lookup(1),
                "miss": sum_lookup(2),
                "bypass": sum_lookup(3),
                "disabled": sum_lookup(4),
                "reasons": reasons(|s| &s.lookup_reasons)
            },
            "store": {
                "admitted": sum_store(0),
                "replaced": sum_store(1),
                "skipped": sum_store(2),
                "superseded_only": sum_store(3),
                "reasons": reasons(|s| &s.store_reasons)
            }
        })
    }
}
