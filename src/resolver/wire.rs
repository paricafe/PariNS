//! Zero-decode synchronous wire cache lookup and encrypted/TCP wire resolution.

use std::{net::IpAddr, time::Instant};

use super::{Delivery, Resolver};
use crate::{config::ResolutionMode, ecs::Context, metrics::Counter, protocol};

pub(crate) enum SyncWireOutcome<'a> {
    Reply(Delivery<'a>),
    Slow,
}

impl Resolver {
    #[inline]
    pub(crate) fn try_resolve_wire_sync(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        encrypted: bool,
        is_udp: bool,
        out: &mut Vec<u8>,
    ) -> SyncWireOutcome<'_> {
        if self.query_log.begin().is_some() {
            return SyncWireOutcome::Slow;
        }
        let Some(fast) = protocol::parse_fast_query(bytes) else {
            return SyncWireOutcome::Slow;
        };
        if self.resolution_mode() == ResolutionMode::Recursive && !fast.rd {
            return SyncWireOutcome::Slow;
        }
        let Ok(context) = Context::classify_wire(None, true, peer, &self.ecs) else {
            return SyncWireOutcome::Slow;
        };
        let (blocked, policy_has_rules) = self.policy.with_policy(|policy| {
            (
                policy.blocks_wire_qname(fast.qname_wire),
                policy.has_rules(),
            )
        });
        if blocked {
            return SyncWireOutcome::Slow;
        }
        let started = Instant::now();
        let limit = if is_udp {
            fast.udp_limit
        } else {
            protocol::MAX_MESSAGE
        };
        let hit = {
            let generation = self.generation.read();
            generation.cache.lookup_wire(
                fast.qname_wire,
                fast.qtype,
                fast.qclass,
                fast.edns,
                fast.dnssec_ok,
                fast.cd,
                fast.rd,
                fast.id,
                fast.ad,
                context.outgoing,
                started,
                encrypted,
                fast.padding_requested,
                limit,
                policy_has_rules,
                self.upstream.authenticates(),
                out,
            )
        };
        let Some(hit) = hit else {
            return SyncWireOutcome::Slow;
        };
        let rcode_counter = match hit.rcode {
            0 => Counter::ResponsesNoerror,
            3 => Counter::ResponsesNxdomain,
            2 => Counter::ResponsesServfail,
            5 => Counter::ResponsesRefused,
            _ => Counter::ResponsesOther,
        };
        self.metrics.record_fast_wire_hit(rcode_counter, started);
        SyncWireOutcome::Reply(Delivery {
            metrics: Some(&self.metrics),
            log: None,
            delivered: false,
        })
    }

    pub(crate) async fn resolve_wire_for_delivery(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
        encrypted: bool,
    ) -> (Option<Vec<u8>>, Delivery<'_>) {
        let mut out = Vec::new();
        if let SyncWireOutcome::Reply(delivery) =
            self.try_resolve_wire_sync(bytes, peer, encrypted, false, &mut out)
        {
            return (Some(out), delivery);
        }
        let (reply, delivery) = self.resolve_for_delivery(bytes, peer, transport).await;
        let encoded = reply.and_then(|reply| {
            if encrypted {
                reply.padding.encode_response(&reply.message, true).ok()
            } else {
                protocol::encode_hop(&reply.message, false, false, 468, protocol::MAX_MESSAGE).ok()
            }
        });
        (encoded, delivery)
    }
}
