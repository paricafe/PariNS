//! Compact canonical binary cache key with stack-allocated lookup probing.

use std::{borrow::Borrow, sync::Arc};

use hickory_proto::{
    op::Message,
    rr::{DNSClass, Name, RecordType},
    serialize::binary::BinDecodable,
};

use super::plain_edns;

const FLAG_EDNS: u8 = 1 << 0;
const FLAG_DNSSEC_OK: u8 = 1 << 1;
const FLAG_CD: u8 = 1 << 2;
const FLAG_RD: u8 = 1 << 3;
const HEADER_LEN: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key(Arc<[u8]>);

impl Borrow<[u8]> for Key {
    #[inline]
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) struct StackKey {
    buf: [u8; 260],
    len: usize,
}

impl StackKey {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[inline]
    pub(crate) fn name_wire(&self) -> &[u8] {
        &self.buf[HEADER_LEN..self.len]
    }

    pub(crate) fn to_key(&self) -> Key {
        Key(Arc::from(&self.buf[..self.len]))
    }

    pub(crate) fn of_query(query: &Message) -> Option<Self> {
        let question = &query.queries[0];
        if question.query_class() != DNSClass::IN || !plain_edns(query) {
            return None;
        }
        let edns = query.edns.is_some();
        let dnssec_ok = query
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        Some(Self::from_parts(
            question.name(),
            question.query_type(),
            question.query_class(),
            edns,
            dnssec_ok,
            query.checking_disabled,
            query.recursion_desired,
        ))
    }

    pub(crate) fn from_parts(
        name: &Name,
        kind: RecordType,
        class: DNSClass,
        edns: bool,
        dnssec_ok: bool,
        checking_disabled: bool,
        recursion_desired: bool,
    ) -> Self {
        let mut buf = [0u8; 260];
        buf[0] = encode_flags(edns, dnssec_ok, checking_disabled, recursion_desired);
        buf[1..3].copy_from_slice(&u16::from(kind).to_be_bytes());
        buf[3..5].copy_from_slice(&u16::from(class).to_be_bytes());
        let mut name_buf = [0u8; 255];
        let name_len = encode_name_wire(name, &mut name_buf);
        buf[HEADER_LEN..HEADER_LEN + name_len].copy_from_slice(&name_buf[..name_len]);
        Self {
            buf,
            len: HEADER_LEN + name_len,
        }
    }

    #[inline]
    pub(crate) fn of_wire(
        qname_wire: &[u8],
        qtype: u16,
        qclass: u16,
        edns: bool,
        dnssec_ok: bool,
        checking_disabled: bool,
        recursion_desired: bool,
    ) -> Option<Self> {
        let mut buf = [0u8; 260];
        buf[0] = encode_flags(edns, dnssec_ok, checking_disabled, recursion_desired);
        buf[1..3].copy_from_slice(&qtype.to_be_bytes());
        buf[3..5].copy_from_slice(&qclass.to_be_bytes());
        let mut src = 0usize;
        let mut dst = HEADER_LEN;
        while src < qname_wire.len() {
            let label_len = usize::from(qname_wire[src]);
            if label_len > 63 || src + 1 + label_len > qname_wire.len() || dst + 1 + label_len > 260
            {
                return None;
            }
            buf[dst] = label_len as u8;
            dst += 1;
            src += 1;
            if label_len == 0 {
                return (src == qname_wire.len()).then_some(Self { buf, len: dst });
            }
            for &byte in &qname_wire[src..src + label_len] {
                buf[dst] = byte.to_ascii_lowercase();
                dst += 1;
            }
            src += label_len;
        }
        None
    }
}

impl Key {
    #[cfg(test)]
    pub(crate) fn of(query: &Message) -> Option<Self> {
        StackKey::of_query(query).map(|key| key.to_key())
    }

    #[inline]
    pub(crate) fn from_parts(
        name: &Name,
        kind: RecordType,
        class: DNSClass,
        edns: bool,
        dnssec_ok: bool,
        checking_disabled: bool,
        recursion_desired: bool,
    ) -> Self {
        StackKey::from_parts(
            name,
            kind,
            class,
            edns,
            dnssec_ok,
            checking_disabled,
            recursion_desired,
        )
        .to_key()
    }

    #[inline]
    pub(crate) fn kind(&self) -> RecordType {
        RecordType::from(u16::from_be_bytes([self.0[1], self.0[2]]))
    }

    #[inline]
    pub(crate) fn class(&self) -> DNSClass {
        DNSClass::from(u16::from_be_bytes([self.0[3], self.0[4]]))
    }

    #[inline]
    pub(crate) fn edns(&self) -> bool {
        (self.0[0] & FLAG_EDNS) != 0
    }

    #[inline]
    pub(crate) fn dnssec_ok(&self) -> bool {
        (self.0[0] & FLAG_DNSSEC_OK) != 0
    }

    #[inline]
    pub(crate) fn checking_disabled(&self) -> bool {
        (self.0[0] & FLAG_CD) != 0
    }

    #[inline]
    pub(crate) fn recursion_desired(&self) -> bool {
        (self.0[0] & FLAG_RD) != 0
    }

    #[inline]
    pub(crate) fn name_wire(&self) -> &[u8] {
        &self.0[HEADER_LEN..]
    }

    #[inline]
    pub(crate) fn name_len(&self) -> usize {
        self.name_wire().len()
    }

    pub(crate) fn name(&self) -> Name {
        Name::from_bytes(self.name_wire()).expect("canonical wire cache key name")
    }

    #[inline]
    pub(crate) fn matches_name_wire(&self, target_wire: &[u8]) -> bool {
        self.name_wire() == target_wire
    }
}

#[inline]
fn encode_flags(
    edns: bool,
    dnssec_ok: bool,
    checking_disabled: bool,
    recursion_desired: bool,
) -> u8 {
    u8::from(edns)
        | (u8::from(dnssec_ok) << 1)
        | (u8::from(checking_disabled) << 2)
        | (u8::from(recursion_desired) << 3)
}

pub(crate) fn encode_name_wire(name: &Name, out: &mut [u8; 255]) -> usize {
    let mut pos = 0usize;
    for label in name.iter() {
        let len = label.len().min(63);
        if pos + 1 + len >= 255 {
            break;
        }
        out[pos] = len as u8;
        pos += 1;
        for &byte in &label[..len] {
            out[pos] = byte.to_ascii_lowercase();
            pos += 1;
        }
    }
    out[pos] = 0;
    pos + 1
}
