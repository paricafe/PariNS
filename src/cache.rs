//! Bounded DNS cache with global recency and separate positive and negative budgets.

use std::{
    borrow::Borrow,
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, HashMap, binary_heap::PeekMut, hash_map::RandomState},
    hash::BuildHasher,
    sync::{
        Arc, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use hickory_proto::{
    dnssec::rdata::DNSSECRData,
    op::{Edns, Message, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, RecordType,
        rdata::opt::{ClientSubnet, EdnsCode},
    },
};
use serde_json::{Value, json};

use crate::{
    config::CacheConfig,
    ecs::Scope,
    protocol::{self, MAX_UDP_PAYLOAD},
};

mod bucket;
mod decision;
mod key;
pub mod persistence;
mod sharing;
mod wire;

use bucket::Bucket;
pub use decision::{
    DecisionReason, LookupDecision, LookupOutcome, LookupResult, StoreDecision, StoreOutcome,
};
use decision::{EvictionReason, EvictionState, Evictions, PartitionSnapshot, ShardSnapshot};
use key::{Key, StackKey};

fn plain_edns(message: &Message) -> bool {
    protocol::edns_within(message, &[EdnsCode::Subnet, EdnsCode::Padding])
}

fn query_rejection(query: &Message) -> DecisionReason {
    if plain_edns(query) {
        DecisionReason::UnsupportedQuery
    } else {
        DecisionReason::UnsupportedEdns
    }
}

fn superseding_edns(message: &Message) -> bool {
    protocol::edns_within(
        message,
        &[EdnsCode::Subnet, EdnsCode::Padding, EdnsCode::Unknown(15)],
    )
}

struct Entry {
    id: u64,
    key: Key,
    wire: Box<[u8]>,
    meta: wire::WireMeta,
    scope: Scope,
    inserted: Instant,
    lifetime_secs: u32,
    retention_secs: u32,
    negative: bool,
    failure: Option<Failure>,
    prefetch: bool,
    refreshed: AtomicBool,
    hits: AtomicU64,
    accessed: AtomicU64,
    charge: usize,
    charged: Arc<AtomicUsize>,
}

impl Entry {
    #[inline]
    fn lifetime(&self) -> Duration {
        Duration::from_secs(u64::from(self.lifetime_secs))
    }

    #[inline]
    fn retention(&self) -> Duration {
        Duration::from_secs(u64::from(self.retention_secs))
    }

    #[inline]
    fn in_prefetch_window(&self, age: Duration, remaining_percent: u8) -> bool {
        let lifetime = self.lifetime();
        self.prefetch
            && !self.negative
            && age < lifetime
            && (lifetime - age).as_millis() * 100
                <= lifetime.as_millis() * u128::from(remaining_percent)
    }

    #[inline]
    fn settle_refresh(&self) -> bool {
        self.refreshed.load(Ordering::Relaxed) && self.refreshed.swap(false, Ordering::AcqRel)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.charged.fetch_sub(self.charge, Ordering::Relaxed);
    }
}

struct Partition {
    entries: HashMap<u64, Arc<Entry>>,
    heap: BinaryHeap<Reverse<(u64, u64)>>,
    charged: Arc<AtomicUsize>,
    max_entries: usize,
    max_bytes: usize,
    evictions: Evictions,
}

impl Partition {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            heap: BinaryHeap::new(),
            charged: Arc::new(AtomicUsize::new(0)),
            max_entries,
            max_bytes,
            evictions: Evictions::default(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = (&u64, &Arc<Entry>)> {
        self.entries.iter()
    }

    #[inline]
    fn peek(&self, id: &u64) -> Option<&Arc<Entry>> {
        self.entries.get(id)
    }

    #[inline]
    fn put(&mut self, id: u64, entry: Arc<Entry>) {
        let accessed = entry.accessed.load(Ordering::Relaxed);
        self.heap.push(Reverse((accessed, id)));
        self.entries.insert(id, entry);
    }

    fn compact_heap(&mut self) {
        if self.entries.is_empty() {
            self.heap.clear();
        } else if self.heap.len() > self.entries.len().saturating_mul(2).saturating_add(64) {
            self.rebuild_heap();
        }
    }

    fn rebuild_heap(&mut self) {
        let mut items = std::mem::take(&mut self.heap).into_vec();
        items.clear();
        items.extend(
            self.entries
                .iter()
                .map(|(&id, entry)| Reverse((entry.accessed.load(Ordering::Relaxed), id))),
        );
        self.heap = BinaryHeap::from(items);
    }

    fn peek_lru(&mut self) -> Option<u64> {
        // Bound logarithmic repairs by the cost of one linear heap rebuild.
        let len = self.heap.len();
        let repairs = len / len.max(2).ilog2() as usize;
        for _ in 0..repairs {
            let mut oldest = self.heap.peek_mut()?;
            let Reverse((recorded, id)) = *oldest;
            let Some(entry) = self.entries.get(&id) else {
                PeekMut::pop(oldest);
                continue;
            };
            let actual = entry.accessed.load(Ordering::Relaxed);
            if actual == recorded {
                return Some(id);
            }
            *oldest = Reverse((actual, id));
        }
        self.rebuild_heap();
        self.heap.peek().map(|&Reverse((_, id))| id)
    }

    fn snapshot(&self) -> PartitionSnapshot {
        PartitionSnapshot {
            entries: self.entries.len(),
            max_entries: self.max_entries,
            bytes: self.charged.load(Ordering::Relaxed),
            max_bytes: self.max_bytes,
            evictions: self.evictions.snapshot(),
        }
    }

    fn fits_after_eviction(&self, charge: usize) -> bool {
        let mut needed =
            (self.charged.load(Ordering::Relaxed) + charge).saturating_sub(self.max_bytes);
        if needed == 0 {
            return true;
        }
        for entry in self.entries.values() {
            if Arc::strong_count(entry) == 2 {
                needed = needed.saturating_sub(entry.charge);
                if needed == 0 {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
#[repr(align(128))]
struct AtomicCounts {
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    rejections: AtomicU64,
    shared_hits: AtomicU64,
    revocations: AtomicU64,
    failure_hits: AtomicU64,
}

#[derive(Default)]
struct CountsSnapshot {
    hits: u64,
    stale_hits: u64,
    misses: u64,
    evictions: u64,
    rejections: u64,
    shared_hits: u64,
    revocations: u64,
    failure_hits: u64,
}

struct ShardState {
    buckets: HashMap<Key, Bucket>,
    partitions: [Partition; 2],
    sharing: sharing::Table,
    learned: usize,
    failures: usize,
}

struct Shard {
    state: RwLock<ShardState>,
    counts: AtomicCounts,
}

impl Shard {
    #[inline]
    fn read(&self) -> RwLockReadGuard<'_, ShardState> {
        self.state.read().expect("cache shard poisoned")
    }

    #[inline]
    fn write(&self) -> RwLockWriteGuard<'_, ShardState> {
        self.state.write().expect("cache shard poisoned")
    }
}

struct Rule {
    name_wire: Box<[u8]>,
    qtype: Option<RecordType>,
    suffix: bool,
    index: usize,
}

#[derive(serde::Serialize)]
struct Policy {
    rule_index: Option<usize>,
    bypass: bool,
    max_ttl_secs: u32,
    negative_ttl_cap_secs: u32,
    prefetch: bool,
    stale: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    StaleFallback,
    Final,
}

pub struct Hit {
    pub message: Message,
    pub scope: Scope,
    pub stale: bool,
    pub refresh: bool,
    pub authentic: bool,
    pub failure: Option<Failure>,
    pub has_cname: bool,
}

pub(crate) struct WireHit {
    pub rcode: u8,
}

#[repr(align(128))]
struct CacheClock(AtomicU64);

pub struct Cache {
    identity: u128,
    config: CacheConfig,
    shards: Vec<Shard>,
    hasher: RandomState,
    rules: Vec<Rule>,
    clock: CacheClock,
    epoch: AtomicU64,
    bypasses: AtomicU64,
    refresh_useful: AtomicU64,
    refresh_unused: AtomicU64,
    diagnostics: decision::Diagnostics,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Observe,
    HitOnly,
    Peek,
}

impl Cache {
    pub fn new(config: CacheConfig) -> Self {
        let negative_entries = config.max_entries * usize::from(config.negative_percent) / 100;
        let positive_entries = config.max_entries - negative_entries;
        let negative_bytes = if negative_entries == 0 {
            0
        } else {
            config.max_bytes * usize::from(config.negative_percent) / 100
        };
        let positive_bytes = config.max_bytes - negative_bytes;
        let mut count = config
            .shards
            .min(positive_entries.max(1))
            .min((positive_bytes / 1024).max(1));
        if negative_entries > 0 {
            count = count
                .min(negative_entries)
                .min((negative_bytes / 1024).max(1));
        }
        let count = count.max(1);
        let portion = |total: usize, i: usize| total / count + usize::from(i < total % count);
        let shards = (0..count)
            .map(|i| Shard {
                state: RwLock::new(ShardState {
                    buckets: HashMap::new(),
                    partitions: [
                        Partition::new(portion(positive_entries, i), portion(positive_bytes, i)),
                        Partition::new(portion(negative_entries, i), portion(negative_bytes, i)),
                    ],
                    sharing: sharing::Table::new(sharing::capacity(config.max_entries, count)),
                    learned: 0,
                    failures: 0,
                }),
                counts: AtomicCounts::default(),
            })
            .collect();
        let mut parsed_rules: Vec<_> = config
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let name = Name::from_ascii(&rule.name)
                    .expect("validated cache rule name")
                    .to_lowercase();
                let mut wire_buf = [0u8; 255];
                let wire_len = key::encode_name_wire(&name, &mut wire_buf);
                (
                    name,
                    Rule {
                        name_wire: Box::from(&wire_buf[..wire_len]),
                        qtype: rule
                            .qtype
                            .as_ref()
                            .map(|q| q.parse().expect("validated cache rule qtype")),
                        suffix: rule.suffix,
                        index,
                    },
                )
            })
            .collect();
        parsed_rules.sort_by_key(|(name, r)| {
            (
                r.suffix,
                std::cmp::Reverse(name.iter().count()),
                r.qtype.is_none(),
                r.index,
            )
        });
        let rules = parsed_rules.into_iter().map(|(_, rule)| rule).collect();
        Self {
            identity: rand::random(),
            config,
            shards,
            hasher: RandomState::new(),
            rules,
            clock: CacheClock(AtomicU64::new(0)),
            epoch: AtomicU64::new(0),
            bypasses: AtomicU64::new(0),
            refresh_useful: AtomicU64::new(0),
            refresh_unused: AtomicU64::new(0),
            diagnostics: decision::Diagnostics::default(),
        }
    }

    pub fn config(&self) -> &CacheConfig {
        &self.config
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn invalidation_token(&self) -> String {
        self.token_at_epoch(self.epoch())
    }

    fn token_at_epoch(&self, epoch: u64) -> String {
        format!("{:032x}:{epoch}", self.identity)
    }

    #[inline]
    fn shard_bytes(&self, key_bytes: &[u8]) -> usize {
        self.hasher.hash_one(key_bytes) as usize % self.shards.len()
    }

    #[inline]
    fn shard(&self, key: &Key) -> usize {
        self.shard_bytes(key.borrow())
    }

    #[inline]
    fn touch_entry(&self, entry: &Entry) {
        let clock = self.clock.0.load(Ordering::Relaxed);
        if entry.accessed.load(Ordering::Relaxed) < clock {
            let next = self.clock.0.fetch_add(1, Ordering::Relaxed) + 1;
            entry.accessed.fetch_max(next, Ordering::Relaxed);
        }
    }

    fn remove_matching(
        &self,
        shard: &mut ShardState,
        key: Option<&[u8]>,
        mut matches: impl FnMut(&Entry) -> bool,
    ) -> usize {
        let mut removed = 0;
        let mut retain_bucket = |bucket: &mut Bucket| {
            bucket.retain(|entry| {
                if !matches(entry) {
                    return true;
                }
                shard.partitions[usize::from(entry.negative)]
                    .entries
                    .remove(&entry.id)
                    .expect("bucket entry belongs to its partition");
                if entry.settle_refresh() {
                    self.refresh_unused.fetch_add(1, Ordering::Relaxed);
                }
                shard.learned -= usize::from(matches!(entry.scope, Scope::Learned { .. }));
                shard.failures -= usize::from(entry.failure.is_some());
                removed += 1;
                false
            });
            !bucket.entries.is_empty()
        };
        if let Some(key) = key {
            if let Some(bucket) = shard.buckets.get_mut(key)
                && !retain_bucket(bucket)
            {
                shard.buckets.remove(key);
            }
        } else {
            shard.buckets.retain(|_, bucket| retain_bucket(bucket));
        }
        if removed != 0 {
            for partition in &mut shard.partitions {
                partition.compact_heap();
            }
        }
        removed
    }

    fn evict(
        &self,
        shard_lock: &Shard,
        shard: &mut ShardState,
        part: usize,
        id: u64,
        now: Instant,
        reason: EvictionReason,
    ) {
        let partition = &mut shard.partitions[part];
        let entry = partition.peek(&id).expect("admission eviction target");
        let age = now.saturating_duration_since(entry.inserted);
        let state = if age < entry.lifetime() {
            EvictionState::Fresh
        } else if age < entry.retention() {
            EvictionState::Retained
        } else {
            EvictionState::Expired
        };
        let key = entry.key.clone();
        partition.evictions.record(reason, state);
        shard_lock.counts.evictions.fetch_add(1, Ordering::Relaxed);
        self.remove_matching(shard, Some(key.borrow()), |entry| entry.id == id);
    }

    fn prune(
        &self,
        shard: &mut ShardState,
        key: &[u8],
        now: Instant,
        mut replace: impl FnMut(&Entry) -> bool,
    ) -> bool {
        let mut superseded = false;
        self.remove_matching(shard, Some(key), |entry| {
            if now.saturating_duration_since(entry.inserted) >= entry.retention() {
                return true;
            }
            let replaced = replace(entry);
            superseded |= replaced;
            replaced
        });
        superseded
    }

    #[inline]
    fn default_policy(&self) -> Policy {
        Policy {
            rule_index: None,
            bypass: !self.config.enabled,
            max_ttl_secs: self.config.max_ttl_secs,
            negative_ttl_cap_secs: self.config.negative_ttl_cap_secs,
            prefetch: self.config.prefetch.enabled,
            stale: self.config.stale.enabled,
        }
    }

    fn policy_wire(&self, name_wire: &[u8], kind: RecordType) -> Policy {
        if self.rules.is_empty() {
            return self.default_policy();
        }
        let matched = self.rules.iter().find(|r| {
            r.qtype.is_none_or(|rule_kind| rule_kind == kind)
                && wire_matches_rule(name_wire, &r.name_wire, r.suffix)
        });
        let rule = matched.map(|r| &self.config.rules[r.index]);
        Policy {
            rule_index: matched.map(|r| r.index),
            bypass: !self.config.enabled || rule.is_some_and(|r| r.bypass),
            max_ttl_secs: rule
                .and_then(|r| r.max_ttl_secs)
                .unwrap_or(self.config.max_ttl_secs),
            negative_ttl_cap_secs: rule
                .and_then(|r| r.negative_ttl_cap_secs)
                .unwrap_or(self.config.negative_ttl_cap_secs),
            prefetch: rule
                .and_then(|r| r.prefetch)
                .unwrap_or(self.config.prefetch.enabled),
            stale: rule
                .and_then(|r| r.stale)
                .unwrap_or(self.config.stale.enabled),
        }
    }

    #[cfg(test)]
    pub fn lookup(
        &self,
        query: &Message,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        allow_stale: bool,
    ) -> Option<Hit> {
        self.lookup_with_decision(query, outgoing, now, allow_stale)
            .hit
    }

    pub fn lookup_with_decision(
        &self,
        query: &Message,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        allow_stale: bool,
    ) -> LookupResult {
        let result = self.lookup_inner(query, outgoing, now, allow_stale, Lookup::Observe);
        self.diagnostics.lookup(result.decision);
        result
    }

    pub fn diagnostics_snapshot(&self) -> Value {
        let mut value = self.diagnostics.snapshot();
        let (mut hits, mut entries, mut revocations) = (0, 0, 0);
        let capacity: Vec<_> = self
            .shards
            .iter()
            .enumerate()
            .map(|(index, shard)| {
                let state = shard.read();
                hits += shard.counts.shared_hits.load(Ordering::Relaxed);
                entries += state.learned;
                revocations += shard.counts.revocations.load(Ordering::Relaxed);
                ShardSnapshot {
                    shard: index,
                    positive: state.partitions[0].snapshot(),
                    negative: state.partitions[1].snapshot(),
                }
            })
            .collect();
        let object = value.as_object_mut().expect("diagnostics object");
        object.insert("ecs_shared_hits".into(), json!(hits));
        object.insert("ecs_shared_entries".into(), json!(entries));
        object.insert("ecs_sharing_revocations".into(), json!(revocations));
        object.insert("capacity".into(), json!({"shards":capacity}));
        value
    }

    pub fn refresh_outcomes(&self) -> (u64, u64) {
        (
            self.refresh_useful.load(Ordering::Relaxed),
            self.refresh_unused.load(Ordering::Relaxed),
        )
    }

    pub fn record_unusable_scope(&self) -> StoreDecision {
        let decision = StoreDecision::skipped(DecisionReason::EcsUnusable);
        self.diagnostics.store(decision);
        decision
    }

    pub fn peek(
        &self,
        query: &Message,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        allow_stale: bool,
    ) -> Option<Hit> {
        self.lookup_inner(query, outgoing, now, allow_stale, Lookup::Peek)
            .hit
    }

    pub(crate) fn lookup_after_miss(
        &self,
        query: &Message,
        outgoing: Option<ClientSubnet>,
        now: Instant,
    ) -> LookupResult {
        let result = self.lookup_inner(query, outgoing, now, false, Lookup::HitOnly);
        if result.hit.is_some() {
            self.diagnostics.lookup(result.decision);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_wire(
        &self,
        qname_wire: &[u8],
        qtype: u16,
        qclass: u16,
        edns: bool,
        dnssec_ok: bool,
        cd: bool,
        rd: bool,
        query_id: u16,
        query_ad: bool,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        encrypted: bool,
        padding_requested: bool,
        udp_limit: usize,
        policy_has_rules: bool,
        authenticates: bool,
        out: &mut Vec<u8>,
    ) -> Option<WireHit> {
        if !self.config.enabled {
            return None;
        }
        let stack_key = StackKey::of_wire(qname_wire, qtype, qclass, edns, dnssec_ok, cd, rd)?;
        let policy = self.policy_wire(stack_key.name_wire(), RecordType::from(qtype));
        if policy.bypass {
            return None;
        }
        let key_slice = stack_key.as_slice();
        let shard = &self.shards[self.shard_bytes(key_slice)];
        let state = shard.read();
        let entry = state
            .buckets
            .get(key_slice)
            .and_then(|bucket| bucket.select(outgoing, now, false))?;
        if entry.failure.is_some() || (policy_has_rules && entry.meta.has_cname()) {
            return None;
        }
        let age = now.saturating_duration_since(entry.inserted);
        // Only the regular path can schedule a refresh from the atomic hit increment.
        if age >= entry.lifetime()
            || entry.in_prefetch_window(age, self.config.prefetch.remaining_percent)
        {
            return None;
        }
        let elapsed = age.as_secs().min(u64::from(u32::MAX)) as u32;
        let authentic = authenticates && entry.meta.stored_ad() && (query_ad || dnssec_ok);
        if !wire::patch_wire_reply(
            &entry.wire,
            &entry.meta,
            query_id,
            rd,
            cd,
            qname_wire,
            elapsed,
            authentic,
            edns,
            dnssec_ok,
            encrypted,
            padding_requested,
            udp_limit,
            out,
        ) {
            return None;
        }
        entry.hits.fetch_add(1, Ordering::Relaxed);
        self.touch_entry(entry);
        shard.counts.hits.fetch_add(1, Ordering::Relaxed);
        if entry.settle_refresh() {
            self.refresh_useful.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(entry.scope, Scope::Learned { .. }) {
            shard.counts.shared_hits.fetch_add(1, Ordering::Relaxed);
        }
        self.diagnostics.lookup(LookupDecision {
            outcome: LookupOutcome::Fresh,
            reason: None,
        });
        Some(WireHit {
            rcode: out[3] & 0x0f,
        })
    }

    fn lookup_inner(
        &self,
        query: &Message,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        allow_stale: bool,
        lookup: Lookup,
    ) -> LookupResult {
        let Some(stack_key) = StackKey::of_query(query) else {
            if lookup == Lookup::Observe && !allow_stale {
                self.bypasses.fetch_add(1, Ordering::Relaxed);
            }
            return LookupResult::empty(LookupOutcome::Bypass, Some(query_rejection(query)));
        };
        if self
            .policy_wire(stack_key.name_wire(), query.queries[0].query_type())
            .bypass
        {
            if lookup == Lookup::Observe && !allow_stale {
                self.bypasses.fetch_add(1, Ordering::Relaxed);
            }
            return LookupResult::empty(
                if self.config.enabled {
                    LookupOutcome::Bypass
                } else {
                    LookupOutcome::Disabled
                },
                Some(DecisionReason::PolicyDisabled),
            );
        }
        let key_slice = stack_key.as_slice();
        let shard = &self.shards[self.shard_bytes(key_slice)];
        let entry = {
            let state = shard.read();
            let hit = state
                .buckets
                .get(key_slice)
                .and_then(|bucket| bucket.select(outgoing, now, allow_stale));
            match hit {
                Some(entry) => {
                    let entry = Arc::clone(entry);
                    if lookup != Lookup::Peek {
                        self.touch_entry(&entry);
                        let fresh =
                            now.saturating_duration_since(entry.inserted) < entry.lifetime();
                        if fresh {
                            shard.counts.hits.fetch_add(1, Ordering::Relaxed);
                        } else {
                            shard.counts.stale_hits.fetch_add(1, Ordering::Relaxed);
                        }
                        if entry.settle_refresh() {
                            if fresh {
                                self.refresh_useful.fetch_add(1, Ordering::Relaxed);
                            } else {
                                self.refresh_unused.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if matches!(entry.scope, Scope::Learned { .. }) {
                            shard.counts.shared_hits.fetch_add(1, Ordering::Relaxed);
                        }
                        if entry.failure.is_some() {
                            shard.counts.failure_hits.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    entry
                }
                None => {
                    let needs_prune = lookup == Lookup::Observe
                        && state
                            .buckets
                            .get(key_slice)
                            .is_some_and(|bucket| bucket.has_expired(now));
                    drop(state);
                    if needs_prune {
                        let mut state = shard.write();
                        self.prune(&mut state, key_slice, now, |_| false);
                    }
                    if lookup == Lookup::Observe && !allow_stale {
                        shard.counts.misses.fetch_add(1, Ordering::Relaxed);
                    }
                    return LookupResult::empty(LookupOutcome::Miss, None);
                }
            }
        };
        let age = now.saturating_duration_since(entry.inserted);
        let stale = age >= entry.lifetime();
        let hits = if lookup != Lookup::Peek {
            entry.hits.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            entry.hits.load(Ordering::Relaxed)
        };
        let refresh = hits >= self.config.prefetch.min_hits
            && entry.in_prefetch_window(age, self.config.prefetch.remaining_percent);
        let elapsed = age.as_secs().min(u64::from(u32::MAX)) as u32;
        let (mut message, authentic) = match wire::build_fast_message(
            &entry.wire,
            &entry.meta,
            query,
            elapsed,
            stale,
            self.config.stale.reply_ttl_secs,
        ) {
            Some(mut message) => {
                let authentic = std::mem::take(&mut message.metadata.authentic_data) && !stale;
                (message, authentic)
            }
            None => {
                let Ok(mut message) = protocol::decode(&entry.wire) else {
                    return LookupResult::empty(
                        LookupOutcome::Bypass,
                        Some(DecisionReason::UncacheableResponse),
                    );
                };
                for rr in message
                    .answers
                    .iter_mut()
                    .chain(&mut message.authorities)
                    .chain(&mut message.additionals)
                {
                    rr.ttl = if stale {
                        self.config.stale.reply_ttl_secs
                    } else {
                        rr.ttl.saturating_sub(elapsed)
                    };
                }
                message.metadata.id = query.id;
                let authentic = std::mem::take(&mut message.metadata.authentic_data) && !stale;
                message.queries = query.queries.clone();
                (message, authentic)
            }
        };
        if let Some(mut response_edns) = protocol::reply_edns(query) {
            if entry.failure.is_some() {
                for option in protocol::extended_errors(&message) {
                    response_edns.options_mut().insert(option);
                }
            }
            message.edns = Some(response_edns);
        } else {
            message.edns = None;
        }
        LookupResult {
            hit: Some(Hit {
                message,
                scope: entry.scope,
                stale,
                refresh,
                authentic,
                failure: entry.failure,
                has_cname: entry.meta.has_cname(),
            }),
            decision: LookupDecision {
                outcome: if stale {
                    LookupOutcome::Stale
                } else {
                    LookupOutcome::Fresh
                },
                reason: None,
            },
        }
    }

    #[cfg(test)]
    pub fn insert_if_epoch(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
    ) -> bool {
        self.insert_decision_if_epoch(query, response, scope, now, epoch)
            .admitted()
    }

    pub fn insert_decision_if_epoch(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
    ) -> StoreDecision {
        let decision = self.admit(query, response, scope, now, epoch, Origin::Answer);
        self.diagnostics.store(decision);
        decision
    }

    pub fn insert_refresh_if_epoch(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
    ) -> StoreDecision {
        let decision = self.admit(query, response, scope, now, epoch, Origin::Refresh);
        self.diagnostics.store(decision);
        decision
    }

    pub(crate) fn supersede_narrower_if_epoch(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
    ) -> StoreDecision {
        let decision = self.admit(query, response, scope, now, epoch, Origin::Narrower);
        self.diagnostics.store(decision);
        decision
    }

    fn admit(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
        origin: Origin,
    ) -> StoreDecision {
        let restore = match origin {
            Origin::Restore(restore) => Some(restore),
            Origin::Answer | Origin::Refresh | Origin::Narrower => None,
        };
        let restoring = restore.is_some();
        let narrower = matches!(origin, Origin::Narrower);
        let Some(stack_key) = StackKey::of_query(query) else {
            return StoreDecision::skipped(query_rejection(query));
        };
        let policy = self.policy_wire(stack_key.name_wire(), query.queries[0].query_type());
        if policy.bypass {
            return StoreDecision::skipped(DecisionReason::PolicyDisabled);
        }
        if !superseding_edns(response) {
            return StoreDecision::skipped(DecisionReason::UnsupportedEdns);
        }
        if response.truncation
            || response.signature.is_some()
            || !matches!(
                response.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return StoreDecision::skipped(DecisionReason::UncacheableResponse);
        }
        let prepared = if narrower {
            Err(DecisionReason::EcsUnusable)
        } else {
            prepare_response(query, response, &policy).and_then(|(stored, lifetime, negative)| {
                let lifetime = restore.map_or(lifetime, |restore| lifetime.min(restore.remaining));
                if lifetime == 0 {
                    return Err(DecisionReason::TtlZero);
                }
                stored
                    .to_vec()
                    .map(|wire| {
                        let meta = wire::parse_wire_layout(&wire, &stored, query);
                        (wire, meta, lifetime, negative)
                    })
                    .map_err(|_| DecisionReason::UncacheableResponse)
            })
        };
        let learning = self.config.ecs_sharing.enabled && !restoring;
        let explicit_family = match scope {
            Scope::Network(network) if network.prefix_len() > 0 => Some(network.addr().is_ipv4()),
            Scope::ExactSource(network) if narrower => Some(network.addr().is_ipv4()),
            _ => None,
        }
        .filter(|_| learning);
        let fingerprint = (learning && !narrower && matches!(scope, Scope::ExactSource(_)))
            .then(|| sharing::fingerprint(&query.queries[0], response))
            .flatten();
        let key = stack_key.to_key();
        let shard_lock = &self.shards[self.shard(&key)];
        let mut shard = shard_lock.write();
        if epoch != self.epoch() {
            shard_lock
                .counts
                .rejections
                .fetch_add(u64::from(!restoring), Ordering::Relaxed);
            return StoreDecision::skipped(DecisionReason::EpochChanged);
        }
        let mut revoked = false;
        let scope = if let Some(ipv4) = explicit_family {
            revoked = shard
                .sharing
                .revoke(&key, ipv4, now, &self.config.ecs_sharing);
            scope
        } else if learning && !narrower {
            let lifetime = prepared
                .as_ref()
                .ok()
                .map(|(_, _, lifetime, _)| Duration::from_secs(u64::from(*lifetime)));
            let observation = shard.sharing.observe(
                &key,
                scope,
                fingerprint,
                lifetime,
                now,
                &self.config.ecs_sharing,
            );
            revoked = observation.revoked;
            observation.scope
        } else {
            scope
        };
        let superseded = self.prune(&mut shard, key.borrow(), now, |entry| {
            if restoring || !scopes_overlap(entry.scope, scope) {
                return false;
            }
            revoked |= explicit_family.is_some() && matches!(entry.scope, Scope::Learned { .. });
            true
        });
        if restoring {
            let Ok((wire, meta, _, negative)) = &prepared else {
                return StoreDecision::skipped(*prepared.as_ref().unwrap_err());
            };
            let charge = charge(wire, &key, meta);
            let p = &shard.partitions[usize::from(*negative)];
            if p.len() >= p.max_entries
                || p.charged.load(Ordering::Relaxed).saturating_add(charge) > p.max_bytes
                || shard.buckets.get(&key).is_some_and(|bucket| {
                    bucket.entries.len() >= self.config.max_variants
                        || bucket
                            .entries
                            .iter()
                            .any(|entry| scopes_overlap(entry.scope, scope))
                })
            {
                return StoreDecision::skipped(DecisionReason::Capacity);
            }
        }
        if revoked {
            shard_lock
                .counts
                .revocations
                .fetch_add(1, Ordering::Relaxed);
        }
        let (wire, meta, lifetime_secs, negative) = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => return StoreDecision::rejected(reason, superseded),
        };
        let retention_secs = if policy.stale && !negative {
            lifetime_secs
                .saturating_add(u32::try_from(self.config.stale.retention_secs).unwrap_or(u32::MAX))
        } else {
            lifetime_secs
        };
        self.place(
            shard_lock,
            &mut shard,
            key,
            Stored {
                wire,
                meta,
                scope,
                lifetime_secs,
                retention_secs,
                negative,
                failure: None,
                prefetch: policy.prefetch,
                refreshed: matches!(origin, Origin::Refresh),
                accessed: restore.map(|restore| restore.accessed),
            },
            now,
            superseded,
        )
    }

    pub fn insert_failure_if_epoch(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
        failure: Failure,
    ) -> StoreDecision {
        let decision = self.admit_failure(query, response, scope, now, epoch, failure);
        self.diagnostics.store(decision);
        decision
    }

    fn admit_failure(
        &self,
        query: &Message,
        response: &Message,
        scope: Scope,
        now: Instant,
        epoch: u64,
        failure: Failure,
    ) -> StoreDecision {
        let Some(stack_key) = StackKey::of_query(query) else {
            return StoreDecision::skipped(query_rejection(query));
        };
        let policy = self.policy_wire(stack_key.name_wire(), query.queries[0].query_type());
        if policy.bypass {
            return StoreDecision::skipped(DecisionReason::PolicyDisabled);
        }
        let lifetime_secs = self
            .config
            .servfail_ttl_secs
            .min(policy.negative_ttl_cap_secs);
        if response.response_code != ResponseCode::ServFail
            || response.truncation
            || response.signature.is_some()
            || !superseding_edns(response)
            || lifetime_secs == 0
        {
            return StoreDecision::skipped(DecisionReason::UncacheableResponse);
        }
        let mut stored = protocol::error_response(query, ResponseCode::ServFail);
        let errors = protocol::extended_errors(response);
        if !errors.is_empty() {
            let edns = stored.edns.get_or_insert_with(|| {
                let mut edns = Edns::new();
                edns.set_max_payload(MAX_UDP_PAYLOAD);
                edns
            });
            for option in errors {
                edns.options_mut().insert(option);
            }
        }
        let Ok(wire) = stored.to_vec() else {
            return StoreDecision::skipped(DecisionReason::UncacheableResponse);
        };
        let meta = wire::parse_wire_layout(&wire, &stored, query);
        let key = stack_key.to_key();
        let shard_lock = &self.shards[self.shard(&key)];
        let mut shard = shard_lock.write();
        if epoch != self.epoch() {
            shard_lock.counts.rejections.fetch_add(1, Ordering::Relaxed);
            return StoreDecision::skipped(DecisionReason::EpochChanged);
        }
        let fresh_answer = shard.buckets.get(&key).is_some_and(|bucket| {
            bucket.entries.iter().any(|entry| {
                entry.failure.is_none()
                    && now.saturating_duration_since(entry.inserted) < entry.lifetime()
                    && scopes_overlap(entry.scope, scope)
            })
        });
        let superseded = self.prune(&mut shard, key.borrow(), now, |entry| {
            !fresh_answer && entry.failure.is_some() && scopes_overlap(entry.scope, scope)
        });
        if fresh_answer {
            return StoreDecision::skipped(DecisionReason::UncacheableResponse);
        }
        self.place(
            shard_lock,
            &mut shard,
            key,
            Stored {
                wire,
                meta,
                scope,
                lifetime_secs,
                retention_secs: lifetime_secs,
                negative: true,
                failure: Some(failure),
                prefetch: false,
                refreshed: false,
                accessed: None,
            },
            now,
            superseded,
        )
    }

    fn place(
        &self,
        shard_lock: &Shard,
        shard: &mut ShardState,
        key: Key,
        stored: Stored,
        now: Instant,
        superseded: bool,
    ) -> StoreDecision {
        let Stored {
            wire,
            meta,
            scope,
            lifetime_secs,
            retention_secs,
            negative,
            failure,
            prefetch,
            refreshed,
            accessed,
        } = stored;
        let charge = charge(&wire, &key, &meta);
        let part = usize::from(negative);
        let partition = &shard.partitions[part];
        if charge > partition.max_bytes
            || partition.max_entries == 0
            || !partition.fits_after_eviction(charge)
        {
            shard_lock.counts.rejections.fetch_add(1, Ordering::Relaxed);
            return StoreDecision::rejected(DecisionReason::Capacity, superseded);
        }
        if let Some(bucket) = shard.buckets.get(&key)
            && bucket.entries.len() >= self.config.max_variants
        {
            let Some(entry) = bucket
                .entries
                .iter()
                .filter(|e| e.negative || !negative)
                .min_by_key(|e| (!e.negative, e.accessed.load(Ordering::Relaxed)))
            else {
                shard_lock.counts.rejections.fetch_add(1, Ordering::Relaxed);
                return StoreDecision::rejected(DecisionReason::VariantLimit, superseded);
            };
            let (p, id) = (usize::from(entry.negative), entry.id);
            self.evict(shard_lock, shard, p, id, now, EvictionReason::Variants);
        }
        loop {
            let (entry_limit, byte_limit) = {
                let p = &shard.partitions[part];
                (
                    p.len() >= p.max_entries,
                    p.charged.load(Ordering::Relaxed) + charge > p.max_bytes,
                )
            };
            if !entry_limit && !byte_limit {
                break;
            }
            let Some(id) = shard.partitions[part].peek_lru() else {
                shard_lock.counts.rejections.fetch_add(1, Ordering::Relaxed);
                return StoreDecision::rejected(DecisionReason::Capacity, superseded);
            };
            let reason = match (entry_limit, byte_limit) {
                (true, true) => EvictionReason::EntriesAndBytes,
                (true, false) => EvictionReason::Entries,
                _ => EvictionReason::Bytes,
            };
            self.evict(shard_lock, shard, part, id, now, reason);
        }
        let id = self.clock.0.fetch_add(1, Ordering::Relaxed) + 1;
        let charged = Arc::clone(&shard.partitions[part].charged);
        charged.fetch_add(charge, Ordering::Relaxed);
        shard.learned += usize::from(matches!(scope, Scope::Learned { .. }));
        shard.failures += usize::from(failure.is_some());
        let entry = Arc::new(Entry {
            id,
            key: key.clone(),
            wire: wire.into_boxed_slice(),
            meta,
            scope,
            inserted: now,
            lifetime_secs,
            retention_secs,
            negative,
            failure,
            prefetch,
            refreshed: AtomicBool::new(refreshed),
            hits: AtomicU64::new(0),
            accessed: AtomicU64::new(accessed.unwrap_or(id)),
            charge,
            charged,
        });
        shard
            .buckets
            .entry(key)
            .or_default()
            .push(Arc::clone(&entry));
        shard.partitions[part].put(id, entry);
        StoreDecision {
            outcome: if superseded {
                StoreOutcome::Replaced
            } else {
                StoreOutcome::Admitted
            },
            reason: None,
        }
    }

    fn target_shards(
        &self,
        name: Option<&Name>,
        kind: Option<RecordType>,
    ) -> BTreeMap<usize, Vec<Key>> {
        let mut targets: BTreeMap<usize, Vec<Key>> = BTreeMap::new();
        if let (Some(name), Some(kind)) = (name, kind) {
            for (edns, dnssec_ok) in [(false, false), (true, false), (true, true)] {
                for checking_disabled in [false, true] {
                    for recursion_desired in [false, true] {
                        let key = Key::from_parts(
                            name,
                            kind,
                            DNSClass::IN,
                            edns,
                            dnssec_ok,
                            checking_disabled,
                            recursion_desired,
                        );
                        targets.entry(self.shard(&key)).or_default().push(key);
                    }
                }
            }
        } else {
            targets.extend((0..self.shards.len()).map(|i| (i, Vec::new())));
        }
        targets
    }

    pub fn invalidate(
        &self,
        name: Option<&Name>,
        kind: Option<RecordType>,
        scope: Option<Scope>,
    ) -> usize {
        let name = name.map(key_name);
        let target_name = name.as_ref().map(|n| {
            let mut buf = [0u8; 255];
            let len = key::encode_name_wire(n, &mut buf);
            (buf, len)
        });
        let targets = self.target_shards(name.as_ref(), kind);
        let mut shards: Vec<_> = targets
            .into_iter()
            .map(|(i, keys)| (self.shards[i].write(), keys))
            .collect();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let mut removed = 0;
        for (shard, keys) in &mut shards {
            let matches_scope = |entry: &Entry| {
                scope.is_none_or(|s| entry.scope == s || learned_serves(entry.scope, s))
            };
            if keys.is_empty() {
                removed += self.remove_matching(shard, None, |entry| {
                    target_name
                        .as_ref()
                        .is_none_or(|(buf, len)| entry.key.matches_name_wire(&buf[..*len]))
                        && kind.is_none_or(|k| entry.key.kind() == k)
                        && matches_scope(entry)
                });
            } else {
                for key in keys.iter() {
                    removed += self.remove_matching(shard, Some(key.borrow()), matches_scope);
                }
            }
            shard.sharing.invalidate(name.as_ref(), kind, scope);
        }
        removed
    }

    pub fn snapshot(&self) -> Value {
        let epoch = self.epoch();
        let cache_token = self.token_at_epoch(epoch);
        let mut counts = CountsSnapshot::default();
        let (mut positive, mut negative, mut bytes, mut learned, mut failures) = (0, 0, 0, 0, 0);
        for shard in &self.shards {
            let state = shard.read();
            positive += state.partitions[0].len();
            negative += state.partitions[1].len();
            bytes += state
                .partitions
                .iter()
                .map(|p| p.charged.load(Ordering::Relaxed))
                .sum::<usize>();
            counts.hits += shard.counts.hits.load(Ordering::Relaxed);
            counts.stale_hits += shard.counts.stale_hits.load(Ordering::Relaxed);
            counts.misses += shard.counts.misses.load(Ordering::Relaxed);
            counts.evictions += shard.counts.evictions.load(Ordering::Relaxed);
            counts.rejections += shard.counts.rejections.load(Ordering::Relaxed);
            counts.shared_hits += shard.counts.shared_hits.load(Ordering::Relaxed);
            counts.revocations += shard.counts.revocations.load(Ordering::Relaxed);
            counts.failure_hits += shard.counts.failure_hits.load(Ordering::Relaxed);
            learned += state.learned;
            failures += state.failures;
        }
        json!({"entries":positive+negative,"bytes":bytes,"positive_entries":positive,
            "negative_entries":negative,"hits":counts.hits,"stale_hits":counts.stale_hits,
            "misses":counts.misses,"bypasses":self.bypasses.load(Ordering::Relaxed),
            "evictions":counts.evictions,"rejections":counts.rejections,
            "max_entries":self.config.max_entries,"max_bytes":self.config.max_bytes,
            "shards":self.shards.len(),"epoch":epoch,"cache_token":cache_token,
            "ecs_shared_hits":counts.shared_hits,"ecs_shared_entries":learned,
            "ecs_sharing_revocations":counts.revocations,
            "servfail_entries":failures,"servfail_hits":counts.failure_hits,
            "refresh_useful":self.refresh_useful.load(Ordering::Relaxed),"refresh_unused":self.refresh_unused.load(Ordering::Relaxed)})
    }

    pub fn inspect(&self, name: &Name, kind: Option<RecordType>, now: Instant) -> Value {
        let name = key_name(name);
        let mut target_buf = [0u8; 255];
        let target_len = key::encode_name_wire(&name, &mut target_buf);
        let mut entries = Vec::new();
        let mut truncated = false;
        let mut sharing = None;
        for (index, keys) in self.target_shards(Some(&name), kind) {
            if truncated && !self.config.ecs_sharing.enabled {
                break;
            }
            let shard = self.shards[index].read();
            if self.config.ecs_sharing.enabled {
                sharing = shard.sharing.states(&name, kind, now).chain(sharing).max();
            }
            if truncated {
                continue;
            }
            let mut append_bucket = |bucket: &Bucket| {
                let available = 256 - entries.len();
                entries.extend(bucket.entries.iter().take(available).cloned());
                bucket.entries.len() > available
            };
            truncated = if kind.is_some() {
                keys.iter()
                    .filter_map(|key| shard.buckets.get(key))
                    .any(append_bucket)
            } else {
                shard.buckets.iter().any(|(key, bucket)| {
                    key.matches_name_wire(&target_buf[..target_len]) && append_bucket(bucket)
                })
            };
        }
        let variants: Vec<_> = entries.iter().map(|e| {
            let age = now.saturating_duration_since(e.inserted);
            json!({"name":e.key.name().to_ascii(),"qtype":e.key.kind().to_string(),
                "dnssec_ok":e.key.dnssec_ok(),"checking_disabled":e.key.checking_disabled(),
                "recursion_desired":e.key.recursion_desired(),"edns":e.key.edns(),
                "scope":e.scope.tag(),"negative":e.negative,"servfail":e.failure.is_some(),
                "fresh_remaining_secs":e.lifetime().saturating_sub(age).as_secs(),
                "retention_remaining_secs":e.retention().saturating_sub(age).as_secs(),
                "hits":e.hits.load(Ordering::Relaxed),"bytes":e.charge,
                "state":if age < e.lifetime() {"fresh"} else if age < e.retention() {"stale"} else {"expired"}})
        }).collect();
        json!({"name":name.to_ascii(),"variants":variants,"truncated":truncated,
            "ecs_sharing":sharing})
    }

    pub fn explain(&self, query: &Message, outgoing: Option<ClientSubnet>, now: Instant) -> Value {
        let Some(stack_key) = StackKey::of_query(query) else {
            return json!({"eligible":false,"reason":"unsupported_query_semantics","policy":null,
                "state":"bypass","scope":null});
        };
        let policy = self.policy_wire(stack_key.name_wire(), query.queries[0].query_type());
        if policy.bypass {
            return json!({"eligible":false,"reason":if self.config.enabled {"rule_bypass"} else {"cache_disabled"},
                "policy":policy,"state":"bypass","scope":null});
        }
        let key_slice = stack_key.as_slice();
        let shard = self.shards[self.shard_bytes(key_slice)].read();
        let bucket = shard.buckets.get(key_slice);
        let fresh = bucket.and_then(|bucket| bucket.select(outgoing, now, false));
        let failure = fresh.and_then(|entry| entry.failure);
        let selected = match (fresh, failure) {
            (Some(entry), Some(Failure::StaleFallback)) => bucket
                .and_then(|b| b.select(outgoing, now, true))
                .or(Some(entry)),
            (Some(entry), _) => Some(entry),
            (None, _) => bucket.and_then(|b| b.select(outgoing, now, true)),
        }
        .map(|e| {
            (
                now.saturating_duration_since(e.inserted) < e.lifetime(),
                e.scope,
                e.failure,
            )
        });
        drop(shard);
        json!({"eligible":true,"reason":match selected {
            Some((_,_,Some(Failure::Final)))=>"cached_dnssec_failure",
            Some((_,_,Some(Failure::StaleFallback)))=>"cached_upstream_failure",
            Some((false,_,None)) if failure.is_some()=>"cached_failure_stale_fallback",
            Some((true,_,None))=>"matching_fresh_scope",Some((false,_,None))=>"failure_only_stale",None=>"no_matching_retained_entry"},
            "policy":policy,"state":match selected {Some((_,_,Some(_)))=>"failure",Some((true,_,None))=>"fresh",Some((false,_,None))=>"stale",None=>"miss"},
            "scope":selected.map(|(_,scope,_)|scope.tag())})
    }
}

#[inline]
fn wire_matches_rule(qname_wire: &[u8], rule_wire: &[u8], suffix: bool) -> bool {
    if !suffix {
        return qname_wire == rule_wire;
    }
    let mut pos = 0usize;
    while pos < qname_wire.len() {
        if &qname_wire[pos..] == rule_wire {
            return true;
        }
        let len = usize::from(qname_wire[pos]);
        if len == 0 {
            break;
        }
        pos += 1 + len;
    }
    false
}

fn charge(wire: &[u8], key: &Key, meta: &wire::WireMeta) -> usize {
    wire.len() + meta.heap_bytes() + key.name_len() + size_of::<Entry>() + size_of::<Key>() + 192
}

fn key_name(name: &Name) -> Name {
    let mut name = name.to_lowercase();
    name.set_fqdn(true);
    name
}

fn scopes_overlap(a: Scope, b: Scope) -> bool {
    match (a, b) {
        (Scope::Network(a) | Scope::ExactSource(a), Scope::Network(b) | Scope::ExactSource(b)) => {
            a.contains(&b.addr()) || b.contains(&a.addr())
        }
        (Scope::Learned { ipv4 }, Scope::Network(n) | Scope::ExactSource(n))
        | (Scope::Network(n) | Scope::ExactSource(n), Scope::Learned { ipv4 }) => {
            n.addr().is_ipv4() == ipv4
        }
        _ => a == b,
    }
}

struct Stored {
    wire: Vec<u8>,
    meta: wire::WireMeta,
    scope: Scope,
    lifetime_secs: u32,
    retention_secs: u32,
    negative: bool,
    failure: Option<Failure>,
    prefetch: bool,
    refreshed: bool,
    accessed: Option<u64>,
}

#[derive(Clone, Copy)]
enum Origin {
    Answer,
    Refresh,
    Narrower,
    Restore(Restore),
}

#[derive(Clone, Copy)]
struct Restore {
    remaining: u32,
    accessed: u64,
}

fn is_negative(question: &Query, response: &Message) -> bool {
    response.response_code == ResponseCode::NXDomain
        || !response
            .answers
            .iter()
            .any(|rr| rr.record_type() == question.query_type())
}

fn prepare_response(
    query: &Message,
    response: &Message,
    config: &Policy,
) -> Result<(Message, u32, bool), DecisionReason> {
    if !plain_edns(response) {
        return Err(DecisionReason::UnsupportedEdns);
    }
    let question = &query.queries[0];
    let negative = is_negative(question, response);
    let mut stored = response.clone();
    let mut lifetime = config.max_ttl_secs;
    if negative {
        let negative_ttl = if response.answers.is_empty() {
            response
                .authorities
                .iter()
                .filter_map(|rr| match &rr.data {
                    RData::SOA(soa)
                        if rr.dns_class == question.query_class()
                            && rr.name.zone_of(question.name()) =>
                    {
                        Some(rr.ttl.min(soa.minimum))
                    }
                    _ => None,
                })
                .min()
                .ok_or(DecisionReason::NegativeWithoutSoa)?
        } else {
            if question.query_type() == RecordType::CNAME {
                return Err(DecisionReason::UncacheableResponse);
            }
            cname_negative_ttl(
                question.name(),
                question.query_class(),
                response,
                query
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok),
            )?
        };
        lifetime = lifetime.min(config.negative_ttl_cap_secs).min(negative_ttl);
    }
    for rr in stored
        .answers
        .iter_mut()
        .chain(&mut stored.authorities)
        .chain(&mut stored.additionals)
    {
        if matches!(rr.record_type(), RecordType::SIG | RecordType::TSIG) {
            return Err(DecisionReason::UncacheableResponse);
        }
        if rr.ttl > i32::MAX as u32 {
            return Err(DecisionReason::TtlZero);
        }
        rr.ttl = rr.ttl.min(config.max_ttl_secs);
        if negative && rr.record_type() == RecordType::SOA {
            rr.ttl = rr.ttl.min(lifetime);
        }
        lifetime = lifetime.min(rr.ttl);
    }
    if lifetime == 0 {
        return Err(DecisionReason::TtlZero);
    }
    stored.metadata.id = 0;
    stored.edns = None;
    Ok((stored, lifetime, negative))
}

fn cname_negative_ttl(
    name: &Name,
    class: DNSClass,
    response: &Message,
    dnssec_ok: bool,
) -> Result<u32, DecisionReason> {
    let mut targets = HashMap::with_capacity(response.answers.len());
    for rr in &response.answers {
        if rr.dns_class != class {
            return Err(DecisionReason::UncacheableResponse);
        }
        match &rr.data {
            RData::CNAME(target) => {
                if targets
                    .insert(&rr.name, &target.0)
                    .is_some_and(|previous| previous != &target.0)
                {
                    return Err(DecisionReason::UncacheableResponse);
                }
            }
            RData::DNSSEC(DNSSECRData::RRSIG(sig))
                if dnssec_ok && sig.input().type_covered == RecordType::CNAME => {}
            _ => return Err(DecisionReason::UncacheableResponse),
        }
    }
    if response
        .answers
        .iter()
        .any(|rr| rr.record_type() == RecordType::RRSIG && !targets.contains_key(&rr.name))
    {
        return Err(DecisionReason::UncacheableResponse);
    }
    let mut terminal = name;
    for _ in 0..targets.len() {
        terminal = targets
            .get(terminal)
            .copied()
            .ok_or(DecisionReason::UncacheableResponse)?;
    }
    if targets.contains_key(terminal) {
        return Err(DecisionReason::UncacheableResponse);
    }

    let mut identity = None;
    let mut lifetime = None;
    for rr in &response.authorities {
        let RData::SOA(soa) = &rr.data else {
            continue;
        };
        if rr.dns_class != class || !rr.name.zone_of(terminal) {
            return Err(DecisionReason::NegativeWithoutSoa);
        }
        if let Some((owner, data)) = identity
            && (owner != &rr.name || data != soa)
        {
            return Err(DecisionReason::UncacheableResponse);
        }
        identity = Some((&rr.name, soa));
        let ttl = rr.ttl.min(soa.minimum);
        lifetime = Some(lifetime.map_or(ttl, |current: u32| current.min(ttl)));
    }
    lifetime.ok_or(DecisionReason::NegativeWithoutSoa)
}

#[cfg(test)]
mod tests;

fn learned_serves(entry: crate::ecs::Scope, filter: crate::ecs::Scope) -> bool {
    use crate::ecs::Scope;
    match (entry, filter) {
        (Scope::Learned { ipv4 }, Scope::Network(network) | Scope::ExactSource(network)) => {
            network.prefix_len() > 0 && network.addr().is_ipv4() == ipv4
        }
        _ => false,
    }
}
