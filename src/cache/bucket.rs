//! Per-key cache bucket with lazy prefix-indexed ECS variant lookup.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Instant};

use hickory_proto::rr::rdata::opt::ClientSubnet;

use super::Entry;
use crate::ecs::Scope;

const INDEX_THRESHOLD: usize = 4;

#[cfg(test)]
thread_local! {
    pub(super) static INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Default)]
enum SlotList {
    #[default]
    Empty,
    One(u16),
    Two([u16; 2]),
    Many(Vec<u16>),
}

impl SlotList {
    fn push(&mut self, slot: u16) {
        match self {
            Self::Empty => *self = Self::One(slot),
            Self::One(first) => *self = Self::Two([*first, slot]),
            Self::Two([a, b]) => *self = Self::Many(vec![*a, *b, slot]),
            Self::Many(items) => items.push(slot),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u16] {
        match self {
            Self::Empty => &[],
            Self::One(slot) => std::slice::from_ref(slot),
            Self::Two(slots) => slots,
            Self::Many(items) => items.as_slice(),
        }
    }
}

#[derive(Default)]
struct EcsIndex {
    v4_mask: u64,
    v6_mask_lo: u128,
    v6_has_128: bool,
    v4_map: HashMap<(u32, u8), SlotList>,
    v6_map: HashMap<(u128, u8), SlotList>,
    special: Vec<u16>,
}

impl EcsIndex {
    fn build(entries: &[Arc<Entry>]) -> Self {
        #[cfg(test)]
        INDEX_BUILDS.set(INDEX_BUILDS.get() + 1);
        let mut index = Self::default();
        for (slot, entry) in entries.iter().enumerate() {
            index.insert(slot as u16, entry.scope);
        }
        index
    }

    fn insert(&mut self, slot: u16, scope: Scope) {
        match scope {
            Scope::Network(net) | Scope::ExactSource(net) => match net.addr() {
                IpAddr::V4(v4) => {
                    let p = net.prefix_len();
                    let net_bits = v4_net_bits(v4, p);
                    self.v4_mask |= 1u64 << p;
                    self.v4_map.entry((net_bits, p)).or_default().push(slot);
                }
                IpAddr::V6(v6) => {
                    let p = net.prefix_len();
                    let net_bits = v6_net_bits(v6, p);
                    if p == 128 {
                        self.v6_has_128 = true;
                    } else {
                        self.v6_mask_lo |= 1u128 << p;
                    }
                    self.v6_map.entry((net_bits, p)).or_default().push(slot);
                }
            },
            Scope::NoEcs | Scope::Privacy { .. } | Scope::Learned { .. } => {
                self.special.push(slot);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Bucket {
    pub(super) entries: Vec<Arc<Entry>>,
    index: Option<Box<EcsIndex>>,
}

impl Bucket {
    #[inline]
    pub(super) fn push(&mut self, entry: Arc<Entry>) {
        let slot = self.entries.len();
        let scope = entry.scope;
        self.entries.push(entry);
        if let Some(index) = &mut self.index {
            index.insert(slot as u16, scope);
        } else if self.entries.len() > INDEX_THRESHOLD {
            self.index = Some(Box::new(EcsIndex::build(&self.entries)));
        }
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Entry) -> bool) {
        let len = self.entries.len();
        self.entries.retain(|entry| keep(entry));
        if len != self.entries.len() && self.index.is_some() {
            self.index = (self.entries.len() > INDEX_THRESHOLD)
                .then(|| Box::new(EcsIndex::build(&self.entries)));
        }
    }

    #[inline]
    pub(super) fn has_expired(&self, now: Instant) -> bool {
        self.entries
            .iter()
            .any(|entry| now.saturating_duration_since(entry.inserted) >= entry.retention())
    }

    #[inline]
    pub(super) fn select(
        &self,
        outgoing: Option<ClientSubnet>,
        now: Instant,
        allow_stale: bool,
    ) -> Option<&Arc<Entry>> {
        let Some(index) = &self.index else {
            return select_linear(&self.entries, outgoing, now, allow_stale);
        };
        select_indexed(&self.entries, index, outgoing, now, allow_stale)
    }
}

#[inline]
fn consider<'a>(
    entry: &'a Arc<Entry>,
    outgoing: Option<ClientSubnet>,
    now: Instant,
    allow_stale: bool,
    best: &mut Option<((bool, u8), &'a Arc<Entry>)>,
) -> bool {
    let age = now.saturating_duration_since(entry.inserted);
    let fresh = age < entry.lifetime();
    if entry.scope.matches(outgoing)
        && age < entry.retention()
        && (fresh || allow_stale)
        && !(allow_stale && entry.failure.is_some())
    {
        let rank = (fresh, entry.scope.prefix_len());
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            *best = Some((rank, entry));
            return fresh;
        }
    }
    false
}

#[inline]
fn select_linear(
    entries: &[Arc<Entry>],
    outgoing: Option<ClientSubnet>,
    now: Instant,
    allow_stale: bool,
) -> Option<&Arc<Entry>> {
    let mut best: Option<((bool, u8), &Arc<Entry>)> = None;
    for entry in entries {
        consider(entry, outgoing, now, allow_stale, &mut best);
    }
    best.map(|(_, entry)| entry)
}

fn select_indexed<'a>(
    entries: &'a [Arc<Entry>],
    index: &EcsIndex,
    outgoing: Option<ClientSubnet>,
    now: Instant,
    allow_stale: bool,
) -> Option<&'a Arc<Entry>> {
    let mut best: Option<((bool, u8), &Arc<Entry>)> = None;
    let Some(ecs) = outgoing.filter(|ecs| ecs.source_prefix() > 0) else {
        for &slot in &index.special {
            consider(
                &entries[usize::from(slot)],
                outgoing,
                now,
                allow_stale,
                &mut best,
            );
        }
        return best.map(|(_, entry)| entry);
    };

    let mut fresh_hit = false;
    match ecs.addr() {
        IpAddr::V4(v4) => {
            let src_prefix = ecs.source_prefix().min(32);
            let addr_u32 = u32::from(v4);
            let mut mask = index.v4_mask & (u64::MAX >> (63 - src_prefix));
            while mask != 0 {
                let p = 63 - mask.leading_zeros() as u8;
                mask ^= 1u64 << p;
                let net_bits = if p == 0 {
                    0
                } else {
                    addr_u32 & (!0u32 << (32 - p))
                };
                if let Some(slots) = index.v4_map.get(&(net_bits, p)) {
                    for &slot in slots.as_slice() {
                        if consider(
                            &entries[usize::from(slot)],
                            outgoing,
                            now,
                            allow_stale,
                            &mut best,
                        ) {
                            fresh_hit = true;
                        }
                    }
                    if fresh_hit {
                        break;
                    }
                }
            }
        }
        IpAddr::V6(v6) => {
            let src_prefix = ecs.source_prefix().min(128);
            let addr_u128 = u128::from(v6);
            if src_prefix == 128
                && index.v6_has_128
                && let Some(slots) = index.v6_map.get(&(addr_u128, 128))
            {
                for &slot in slots.as_slice() {
                    if consider(
                        &entries[usize::from(slot)],
                        outgoing,
                        now,
                        allow_stale,
                        &mut best,
                    ) {
                        fresh_hit = true;
                    }
                }
            }
            if !fresh_hit {
                let max_p = src_prefix.min(127);
                let mut mask = index.v6_mask_lo & (u128::MAX >> (127 - max_p));
                while mask != 0 {
                    let p = 127 - mask.leading_zeros() as u8;
                    mask ^= 1u128 << p;
                    let net_bits = if p == 0 {
                        0
                    } else {
                        addr_u128 & (!0u128 << (128 - p))
                    };
                    if let Some(slots) = index.v6_map.get(&(net_bits, p)) {
                        for &slot in slots.as_slice() {
                            if consider(
                                &entries[usize::from(slot)],
                                outgoing,
                                now,
                                allow_stale,
                                &mut best,
                            ) {
                                fresh_hit = true;
                            }
                        }
                        if fresh_hit {
                            break;
                        }
                    }
                }
            }
        }
    }
    if !fresh_hit {
        for &slot in &index.special {
            consider(
                &entries[usize::from(slot)],
                outgoing,
                now,
                allow_stale,
                &mut best,
            );
        }
    }
    best.map(|(_, entry)| entry)
}

#[inline]
fn v4_net_bits(v4: std::net::Ipv4Addr, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::from(v4) & (!0u32 << (32 - prefix))
    }
}

#[inline]
fn v6_net_bits(v6: std::net::Ipv6Addr, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::from(v6) & (!0u128 << (128 - prefix))
    }
}
