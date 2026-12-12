//! ECS provenance, validation, and response scope.

use std::net::IpAddr;

use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Edns, Message, ResponseCode},
    rr::{
        DNSClass, RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use ipnet::IpNet;

use crate::{
    config::EcsConfig,
    protocol::{self, MAX_UDP_PAYLOAD},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    NoEcs,
    Privacy { ipv4: bool },
    Network(IpNet),
    ExactSource(IpNet),
    Learned { ipv4: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseScope {
    pub cache: Option<Scope>,
    pub supersede: Option<Scope>,
    pub reply: Option<u8>,
}

#[derive(Clone)]
pub struct Context {
    pub outgoing: Option<ClientSubnet>,
    incoming: Option<ClientSubnet>,
}

fn max_prefix(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

pub fn subnet(message: &Message) -> Option<ClientSubnet> {
    match message.edns.as_ref()?.option(EdnsCode::Subnet)? {
        EdnsOption::Subnet(subnet) => Some(*subnet),
        _ => None,
    }
}

pub fn set_subnet(message: &mut Message, subnet: Option<ClientSubnet>) {
    if let Some(edns) = &mut message.edns {
        edns.options_mut().remove(EdnsCode::Subnet);
    }
    if let Some(subnet) = subnet {
        let edns = message.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_max_payload(MAX_UDP_PAYLOAD);
            edns
        });
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
    }
}

impl Context {
    #[inline]
    pub fn classify(
        query: &Message,
        peer: IpAddr,
        config: &EcsConfig,
    ) -> std::result::Result<Self, ResponseCode> {
        let incoming = subnet(query);
        let qclass_in = query.queries[0].query_class() == DNSClass::IN;
        Self::classify_wire(incoming, qclass_in, peer, config)
    }

    #[inline]
    pub(crate) fn classify_wire(
        incoming: Option<ClientSubnet>,
        qclass_in: bool,
        peer: IpAddr,
        config: &EcsConfig,
    ) -> std::result::Result<Self, ResponseCode> {
        if incoming.is_some_and(|ecs| ecs.scope_prefix() != 0) {
            return Err(ResponseCode::FormErr);
        }
        if !config.enabled || !qclass_in {
            return Ok(Self {
                incoming: None,
                outgoing: None,
            });
        }
        let peer = peer.to_canonical();
        let cap = |addr: IpAddr| {
            if addr.is_ipv4() {
                config.ipv4_prefix
            } else {
                config.ipv6_prefix
            }
        };
        let (address, source) = if let Some(ecs) = incoming {
            let network =
                IpNet::new(ecs.addr(), ecs.source_prefix()).map_err(|_| ResponseCode::FormErr)?;
            if ecs.source_prefix() > 0 && !network.contains(&peer) {
                return Err(ResponseCode::Refused);
            }
            (ecs.addr(), ecs.source_prefix().min(cap(ecs.addr())))
        } else {
            (peer, cap(peer))
        };
        let network = IpNet::new(address, source)
            .map_err(|_| ResponseCode::FormErr)?
            .trunc();
        let outgoing = ClientSubnet::new(network.addr(), source, 0);
        Ok(Self {
            incoming,
            outgoing: Some(outgoing),
        })
    }

    pub fn outbound_query(&self, query: &Message) -> Message {
        let mut outgoing_query = query.clone();
        protocol::normalize_query_flags(&mut outgoing_query);
        if let Some(edns) = &mut outgoing_query.edns {
            edns.set_max_payload(MAX_UDP_PAYLOAD);
        }
        set_subnet(&mut outgoing_query, self.outgoing);
        outgoing_query
    }

    pub fn prepare(
        query: &Message,
        peer: IpAddr,
        config: &EcsConfig,
    ) -> std::result::Result<(Message, Self), ResponseCode> {
        let context = Self::classify(query, peer, config)?;
        let outbound = context.outbound_query(query);
        Ok((outbound, context))
    }

    pub fn source_scope(&self) -> Option<Scope> {
        match self.outgoing {
            None => Some(Scope::NoEcs),
            Some(sent) if sent.source_prefix() == 0 => Some(Scope::Privacy {
                ipv4: sent.addr().is_ipv4(),
            }),
            Some(sent) => IpNet::new(sent.addr(), sent.source_prefix())
                .ok()
                .map(|network| Scope::ExactSource(network.trunc())),
        }
    }

    pub fn response_scope(&self, response: &Message) -> ResponseScope {
        let Some(received) = subnet(response) else {
            let cache = self.source_scope();
            return ResponseScope {
                cache,
                supersede: None,
                reply: cache.and_then(|scope| scope.reply_scope(self.outgoing)),
            };
        };
        let Some(sent) = self.outgoing.filter(|sent| {
            received.addr() == sent.addr()
                && received.source_prefix() == sent.source_prefix()
                && received.scope_prefix() <= max_prefix(sent.addr())
        }) else {
            return ResponseScope {
                cache: None,
                supersede: None,
                reply: None,
            };
        };
        let prefix = received.scope_prefix();
        if prefix > sent.source_prefix() {
            return ResponseScope {
                cache: None,
                supersede: self.source_scope(),
                reply: Some(prefix),
            };
        }
        let cache = if sent.source_prefix() == 0 {
            self.source_scope()
        } else {
            IpNet::new(sent.addr(), prefix)
                .ok()
                .map(|network| Scope::Network(network.trunc()))
        };
        ResponseScope {
            cache,
            supersede: None,
            reply: Some(prefix),
        }
    }

    pub fn finish(&self, query: &Message, response: &mut Message, scope: Option<u8>) {
        if query.edns.is_none() && u16::from(response.metadata.response_code) > 15 {
            *response = protocol::error_response(query, ResponseCode::ServFail);
            return;
        }
        response.metadata.id = query.id;
        response.metadata.recursion_desired = query.recursion_desired;
        response.metadata.checking_disabled = query.checking_disabled;
        response.metadata.authentic_data = false;
        if !(response.queries.len() == 1
            && query.queries.len() == 1
            && response.queries[0].query_type() == query.queries[0].query_type()
            && response.queries[0].query_class() == query.queries[0].query_class()
            && response.queries[0].name().is_fqdn() == query.queries[0].name().is_fqdn()
            && response.queries[0]
                .name()
                .iter()
                .eq(query.queries[0].name().iter()))
        {
            response.queries = query.queries.clone();
        }
        set_subnet(response, None);
        if let Some(client_edns) = &query.edns {
            let edns = response.edns.get_or_insert_with(Edns::new);
            edns.flags_mut().z = 0;
            edns.set_version(0)
                .set_max_payload(MAX_UDP_PAYLOAD)
                .set_dnssec_ok(client_edns.flags().dnssec_ok);
            let cookie = EdnsCode::from(10);
            if client_edns.option(cookie).is_none() {
                edns.options_mut().remove(cookie);
            }
        } else {
            response.edns = None;
        }
        if let Some(original) = self.incoming {
            let echoed = ClientSubnet::new(
                original.addr(),
                original.source_prefix(),
                scope
                    .unwrap_or(original.source_prefix())
                    .min(max_prefix(original.addr())),
            );
            set_subnet(response, Some(echoed));
        }
    }
}

pub fn response_matches(query: &Message, response: &Message) -> bool {
    match (subnet(query), subnet(response)) {
        (_, None) => true,
        (Some(sent), Some(received)) => {
            sent.addr() == received.addr() && sent.source_prefix() == received.source_prefix()
        }
        (None, Some(_)) => false,
    }
}

impl Scope {
    pub fn matches(self, outgoing: Option<ClientSubnet>) -> bool {
        match (self, outgoing) {
            (Self::NoEcs, None) => true,
            (Self::Privacy { ipv4 }, Some(ecs)) => {
                ecs.source_prefix() == 0 && ipv4 == ecs.addr().is_ipv4()
            }
            (Self::Network(network), Some(ecs)) => {
                ecs.source_prefix() > 0
                    && network.prefix_len() <= ecs.source_prefix()
                    && network.contains(&ecs.addr())
            }
            (Self::ExactSource(network), Some(ecs)) => {
                ecs.source_prefix() > 0
                    && network.prefix_len() == ecs.source_prefix()
                    && IpNet::new(ecs.addr(), ecs.source_prefix())
                        .is_ok_and(|sent| sent.trunc() == network)
            }
            (Self::Learned { ipv4 }, Some(ecs)) => {
                ecs.source_prefix() > 0 && ipv4 == ecs.addr().is_ipv4()
            }
            _ => false,
        }
    }

    pub fn prefix_len(self) -> u8 {
        match self {
            Self::Network(network) | Self::ExactSource(network) => network.prefix_len(),
            _ => 0,
        }
    }

    pub fn reply_scope(self, outgoing: Option<ClientSubnet>) -> Option<u8> {
        match self {
            Self::NoEcs => None,
            Self::Learned { .. } => outgoing.map(|ecs| ecs.source_prefix()),
            _ => Some(self.prefix_len()),
        }
    }

    pub fn tag(self) -> String {
        match self {
            Self::NoEcs => "no_ecs".into(),
            Self::Privacy { ipv4: true } => "privacy_v4".into(),
            Self::Privacy { ipv4: false } => "privacy_v6".into(),
            Self::Network(network) => network.to_string(),
            Self::ExactSource(network) => format!("exact_ecs:{network}"),
            Self::Learned { ipv4: true } => "learned_v4".into(),
            Self::Learned { ipv4: false } => "learned_v6".into(),
        }
    }

    pub fn parse_tag(text: &str) -> Result<Self> {
        Ok(match text {
            "no_ecs" => Self::NoEcs,
            "privacy_v4" => Self::Privacy { ipv4: true },
            "privacy_v6" => Self::Privacy { ipv4: false },
            "learned_v4" => Self::Learned { ipv4: true },
            "learned_v6" => Self::Learned { ipv4: false },
            _ => {
                if let Some(network) = text.strip_prefix("exact_ecs:") {
                    let parsed: IpNet = network.parse()?;
                    ensure!(
                        parsed.prefix_len() > 0
                            && parsed == parsed.trunc()
                            && network == parsed.to_string(),
                        "exact ECS scope requires a nonzero canonical CIDR"
                    );
                    Self::ExactSource(parsed)
                } else {
                    Self::Network(text.parse::<IpNet>()?.trunc())
                }
            }
        })
    }
}

pub fn validate_wire(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() >= 12, "truncated DNS header");
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ancount = u32::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    let nscount = u32::from(u16::from_be_bytes([bytes[8], bytes[9]]));
    let arcount = u32::from(u16::from_be_bytes([bytes[10], bytes[11]]));
    let mut pos = 12usize;
    for _ in 0..qdcount {
        protocol::skip_wire_name(bytes, &mut pos)?;
        ensure!(pos + 4 <= bytes.len(), "truncated DNS question");
        pos += 4;
    }
    let records = ancount + nscount + arcount;
    let mut ecs_count = 0;
    let mut padding_count = 0;
    let opt_type = u16::from(RecordType::OPT);
    for _ in 0..records {
        protocol::skip_wire_name(bytes, &mut pos)?;
        ensure!(pos + 10 <= bytes.len(), "truncated DNS record");
        let kind = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let length = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
        pos += 10;
        ensure!(pos + length <= bytes.len(), "truncated DNS record data");
        let data = &bytes[pos..pos + length];
        pos += length;
        if kind != opt_type {
            continue;
        }
        let mut opt_pos = 0usize;
        while opt_pos < data.len() {
            ensure!(opt_pos + 4 <= data.len(), "truncated EDNS option");
            let code = u16::from_be_bytes([data[opt_pos], data[opt_pos + 1]]);
            let opt_len = usize::from(u16::from_be_bytes([data[opt_pos + 2], data[opt_pos + 3]]));
            opt_pos += 4;
            ensure!(
                opt_pos + opt_len <= data.len(),
                "truncated EDNS option data"
            );
            let opt_data = &data[opt_pos..opt_pos + opt_len];
            opt_pos += opt_len;
            if code == 12 {
                padding_count += 1;
                ensure!(padding_count == 1, "duplicate EDNS Padding");
            }
            if code != 8 {
                continue;
            }
            ecs_count += 1;
            ensure!(
                ecs_count == 1 && opt_data.len() >= 4,
                "invalid or duplicate ECS"
            );
            let family = u16::from_be_bytes([opt_data[0], opt_data[1]]);
            let bits = match family {
                1 => 32,
                2 => 128,
                _ => anyhow::bail!("invalid ECS family"),
            };
            let source = opt_data[2];
            ensure!(source <= bits && opt_data[3] <= bits, "invalid ECS prefix");
            ensure!(
                opt_data.len() == 4 + usize::from(source.div_ceil(8)),
                "invalid ECS address length"
            );
            if !source.is_multiple_of(8) {
                ensure!(
                    opt_data[opt_data.len() - 1] & ((1u8 << (8 - source % 8)) - 1) == 0,
                    "nonzero ECS padding bits"
                );
            }
        }
    }
    Ok(())
}
