//! Precomputed wire-template metadata for zero-decode cache hits.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record,
        rdata::{A, AAAA},
    },
};

use crate::protocol::{self, MAX_MESSAGE, MAX_UDP_PAYLOAD};

const FLAG_HAS_CNAME: u8 = 1 << 0;
const FLAG_STORED_AD: u8 = 1 << 1;
const FLAG_FAST_ADDR: u8 = 1 << 2;

#[derive(Clone, Debug)]
pub(super) enum TtlOffsets {
    Inline { len: u8, offsets: [u16; 7] },
    Heap(Box<[u16]>),
}

impl TtlOffsets {
    fn from_vec(offsets: Vec<u16>) -> Self {
        if offsets.len() <= 7 {
            let mut inline = [0u16; 7];
            for (dst, &src) in inline.iter_mut().zip(&offsets) {
                *dst = src;
            }
            Self::Inline {
                len: offsets.len() as u8,
                offsets: inline,
            }
        } else {
            Self::Heap(offsets.into_boxed_slice())
        }
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u16] {
        match self {
            Self::Inline { len, offsets } => &offsets[..usize::from(*len)],
            Self::Heap(slice) => slice,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct WireMeta {
    pub(super) qname_len: u16,
    flags: u8,
    pub(super) ttl_offsets: TtlOffsets,
}

impl WireMeta {
    pub(super) fn heap_bytes(&self) -> usize {
        match &self.ttl_offsets {
            TtlOffsets::Inline { .. } => 0,
            TtlOffsets::Heap(offsets) => std::mem::size_of_val(offsets.as_ref()),
        }
    }

    fn empty() -> Self {
        Self {
            qname_len: 0,
            flags: 0,
            ttl_offsets: TtlOffsets::Inline {
                len: 0,
                offsets: [0; 7],
            },
        }
    }

    #[inline]
    pub(super) fn has_cname(&self) -> bool {
        (self.flags & FLAG_HAS_CNAME) != 0
    }

    #[inline]
    pub(super) fn stored_ad(&self) -> bool {
        (self.flags & FLAG_STORED_AD) != 0
    }

    #[inline]
    pub(super) fn fast_addr(&self) -> bool {
        (self.flags & FLAG_FAST_ADDR) != 0
    }
}

pub(super) fn parse_wire_layout(wire: &[u8], stored: &Message, query: &Message) -> WireMeta {
    if wire.len() < 12
        || stored.queries.len() != 1
        || query.queries.len() != 1
        || stored.queries[0].name() != query.queries[0].name()
        || stored.queries[0].query_type() != query.queries[0].query_type()
        || stored.queries[0].query_class() != query.queries[0].query_class()
    {
        return WireMeta::empty();
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    if qdcount != 1 {
        return WireMeta::empty();
    }
    let ancount = usize::from(u16::from_be_bytes([wire[6], wire[7]]));
    let nscount = usize::from(u16::from_be_bytes([wire[8], wire[9]]));
    let arcount = usize::from(u16::from_be_bytes([wire[10], wire[11]]));
    let mut pos = 12usize;
    loop {
        let Some(&label_len) = wire.get(pos) else {
            return WireMeta::empty();
        };
        if label_len > 63 {
            return WireMeta::empty();
        }
        pos += 1;
        if label_len == 0 {
            break;
        }
        pos += usize::from(label_len);
        if pos > wire.len() || pos - 12 > 255 {
            return WireMeta::empty();
        }
    }
    let qname_len = pos - 12;
    if pos + 4 > wire.len() {
        return WireMeta::empty();
    }
    pos += 4;

    let total_rrs = ancount + nscount + arcount;
    let mut ttl_offsets = Vec::with_capacity(total_rrs.min(16));
    let mut flags = if (wire[3] & 0x20) != 0 {
        FLAG_STORED_AD
    } else {
        0
    };
    for idx in 0..total_rrs {
        if protocol::skip_wire_name(wire, &mut pos).is_err() || pos + 10 > wire.len() {
            return WireMeta::empty();
        }
        let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let ttl_off = pos + 4;
        let rdlen = usize::from(u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]));
        pos += 10;
        if pos + rdlen > wire.len() {
            return WireMeta::empty();
        }
        if rtype != 41 {
            let Ok(off) = u16::try_from(ttl_off) else {
                return WireMeta::empty();
            };
            ttl_offsets.push(off);
            if idx < ancount && rtype == 5 {
                flags |= FLAG_HAS_CNAME;
            }
        }
        pos += rdlen;
    }
    if pos != wire.len() {
        return WireMeta::empty();
    }

    let stored_qname = stored.queries[0].name();
    let fast_addr = stored.response_code == ResponseCode::NoError
        && stored.authorities.is_empty()
        && stored.additionals.is_empty()
        && stored.edns.is_none()
        && stored.signature.is_none()
        && !stored.answers.is_empty()
        && ttl_offsets.len() == stored.answers.len()
        && stored.answers.iter().zip(&ttl_offsets).all(|(rr, &off)| {
            let off = usize::from(off);
            if rr.dns_class != DNSClass::IN || !rr.name.iter().eq(stored_qname.iter()) {
                return false;
            }
            if off + 6 > wire.len() {
                return false;
            }
            let rdlen = usize::from(u16::from_be_bytes([wire[off + 4], wire[off + 5]]));
            off + 6 + rdlen <= wire.len()
                && match &rr.data {
                    RData::A(_) => rdlen == 4,
                    RData::AAAA(_) => rdlen == 16,
                    _ => false,
                }
        });
    if fast_addr {
        flags |= FLAG_FAST_ADDR;
    }
    WireMeta {
        qname_len: qname_len as u16,
        flags,
        ttl_offsets: TtlOffsets::from_vec(ttl_offsets),
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub(super) fn patch_wire_reply(
    wire: &[u8],
    meta: &WireMeta,
    query_id: u16,
    rd: bool,
    cd: bool,
    qname_wire: &[u8],
    elapsed_secs: u32,
    authentic: bool,
    edns: bool,
    dnssec_ok: bool,
    encrypted: bool,
    padding_requested: bool,
    udp_limit: usize,
    out: &mut Vec<u8>,
) -> bool {
    let qname_len = usize::from(meta.qname_len);
    if qname_len == 0 || qname_wire.len() != qname_len || 12 + qname_len > wire.len() {
        return false;
    }
    let opt_base = wire.len() + if edns { 11 } else { 0 };
    let pad_len = if encrypted && padding_requested && edns && opt_base + 4 <= MAX_MESSAGE {
        let with_header = opt_base + 4;
        Some(((468 - with_header % 468) % 468).min(MAX_MESSAGE - with_header))
    } else {
        None
    };
    let final_len = opt_base + pad_len.map_or(0, |len| 4 + len);
    let limit = if encrypted { MAX_MESSAGE } else { udp_limit };
    if final_len > limit {
        return false;
    }

    out.clear();
    out.reserve(final_len);
    out.extend_from_slice(wire);
    out[0..2].copy_from_slice(&query_id.to_be_bytes());
    if rd {
        out[2] |= 0x01;
    } else {
        out[2] &= !0x01;
    }
    if authentic {
        out[3] |= 0x20;
    } else {
        out[3] &= !0x20;
    }
    if cd {
        out[3] |= 0x10;
    } else {
        out[3] &= !0x10;
    }
    out[12..12 + qname_len].copy_from_slice(qname_wire);

    if elapsed_secs != 0 {
        for &offset in meta.ttl_offsets.as_slice() {
            let off = usize::from(offset);
            let ttl = u32::from_be_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
            out[off..off + 4].copy_from_slice(&ttl.saturating_sub(elapsed_secs).to_be_bytes());
        }
    }

    if edns {
        let arcount = u16::from_be_bytes([out[10], out[11]]).saturating_add(1);
        out[10..12].copy_from_slice(&arcount.to_be_bytes());
        let rdlen = pad_len.map_or(0u16, |len| (4 + len) as u16);
        let opt_flags = if dnssec_ok { 0x80u8 } else { 0x00u8 };
        let payload = MAX_UDP_PAYLOAD.to_be_bytes();
        let rdlen_be = rdlen.to_be_bytes();
        out.extend_from_slice(&[
            0x00,
            0x00,
            41,
            payload[0],
            payload[1],
            0x00,
            0x00,
            opt_flags,
            0x00,
            rdlen_be[0],
            rdlen_be[1],
        ]);
        if let Some(len) = pad_len {
            let len_be = (len as u16).to_be_bytes();
            out.extend_from_slice(&[0x00, 12, len_be[0], len_be[1]]);
            out.resize(out.len() + len, 0);
        }
    }
    true
}

pub(super) fn build_fast_message(
    wire: &[u8],
    meta: &WireMeta,
    query: &Message,
    elapsed_secs: u32,
    stale: bool,
    stale_ttl_secs: u32,
) -> Option<Message> {
    if !meta.fast_addr() || meta.qname_len == 0 {
        return None;
    }
    let qname_len = usize::from(meta.qname_len);
    if wire.len() < 12 + qname_len || query.queries.len() != 1 {
        return None;
    }
    let qname = query.queries[0].name();
    if !wire_name_eq_exact(&wire[12..12 + qname_len], qname) {
        return None;
    }
    let mut message = Message::new(query.id, MessageType::Response, OpCode::Query);
    message.metadata.authoritative = (wire[2] & 0x04) != 0;
    message.metadata.truncation = (wire[2] & 0x02) != 0;
    message.metadata.recursion_desired = (wire[2] & 0x01) != 0;
    message.metadata.recursion_available = (wire[3] & 0x80) != 0;
    message.metadata.authentic_data = meta.stored_ad() && !stale;
    message.metadata.checking_disabled = (wire[3] & 0x10) != 0;
    message.metadata.response_code = ResponseCode::NoError;
    message.queries = query.queries.clone();
    let offsets = meta.ttl_offsets.as_slice();
    message.answers.reserve(offsets.len());
    for &offset in offsets {
        let off = usize::from(offset);
        let ttl = if stale {
            stale_ttl_secs
        } else {
            u32::from_be_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]])
                .saturating_sub(elapsed_secs)
        };
        let rdlen = usize::from(u16::from_be_bytes([wire[off + 4], wire[off + 5]]));
        let rdata_start = off + 6;
        let rdata = match rdlen {
            4 => RData::A(A(Ipv4Addr::new(
                wire[rdata_start],
                wire[rdata_start + 1],
                wire[rdata_start + 2],
                wire[rdata_start + 3],
            ))),
            16 => {
                let octets: [u8; 16] = wire[rdata_start..rdata_start + 16].try_into().ok()?;
                RData::AAAA(AAAA(Ipv6Addr::from(octets)))
            }
            _ => return None,
        };
        let mut record = Record::from_rdata(qname.clone(), ttl, rdata);
        record.dns_class = DNSClass::IN;
        message.answers.push(record);
    }
    Some(message)
}

#[inline]
fn wire_name_eq_exact(mut wire_qname: &[u8], name: &Name) -> bool {
    for label in name.iter() {
        let Some((&len, rest)) = wire_qname.split_first() else {
            return false;
        };
        if usize::from(len) != label.len() || rest.len() < label.len() {
            return false;
        }
        let (wire_label, tail) = rest.split_at(label.len());
        if wire_label != label {
            return false;
        }
        wire_qname = tail;
    }
    wire_qname == [0]
}
