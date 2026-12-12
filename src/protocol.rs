//! DNS message admission, error responses, and per-hop encoding (padding and UDP
//! truncation).

use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Edns, Header, Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
    serialize::binary::{BinDecodable, BinDecoder},
};

pub const MAX_MESSAGE: usize = u16::MAX as usize;
pub const MAX_UDP_PAYLOAD: u16 = 1232;

pub(crate) fn skip_wire_name(bytes: &[u8], pos: &mut usize) -> Result<()> {
    let mut i = *pos;
    let mut total = 0usize;
    loop {
        let len = *bytes
            .get(i)
            .ok_or_else(|| anyhow::anyhow!("truncated DNS name"))?;
        match len & 0xC0 {
            0x00 => {
                i += 1;
                if len == 0 {
                    total += 1;
                    ensure!(total <= 255, "DNS name too long");
                    *pos = i;
                    return Ok(());
                }
                let label_len = usize::from(len);
                total += 1 + label_len;
                ensure!(total <= 255, "DNS name too long");
                ensure!(i + label_len <= bytes.len(), "truncated DNS label");
                i += label_len;
            }
            0xC0 => {
                ensure!(i + 2 <= bytes.len(), "truncated DNS name pointer");
                *pos = i + 2;
                return Ok(());
            }
            _ => anyhow::bail!("invalid DNS label prefix"),
        }
    }
}

pub fn has_padding(message: &Message) -> bool {
    message
        .edns
        .as_ref()
        .is_some_and(|e| e.option(EdnsCode::from(12)).is_some())
}

pub fn strip_padding(message: &mut Message) {
    if let Some(edns) = &mut message.edns {
        edns.options_mut().remove(EdnsCode::from(12));
    }
}

pub fn edns_within(message: &Message, allowed: &[EdnsCode]) -> bool {
    message.edns.as_ref().is_none_or(|edns| {
        edns.version() == 0
            && edns
                .options()
                .options
                .iter()
                .all(|(code, _)| allowed.contains(code))
    })
}

pub fn reply_edns(query: &Message) -> Option<Edns> {
    query.edns.as_ref().map(|client| {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP_PAYLOAD)
            .set_dnssec_ok(client.flags().dnssec_ok);
        edns
    })
}

pub fn extended_errors(message: &Message) -> Vec<EdnsOption> {
    message
        .edns
        .iter()
        .flat_map(|edns| &edns.options().options)
        .filter(|(code, _)| *code == EdnsCode::Unknown(15))
        .map(|(_, option)| option.clone())
        .collect()
}

pub fn strip_tcp_keepalive(message: &mut Message) {
    if let Some(edns) = &mut message.edns {
        edns.options_mut().remove(EdnsCode::Keepalive);
    }
}

pub fn encode_hop(
    message: &Message,
    encrypted: bool,
    requested: bool,
    block: usize,
    limit: usize,
) -> Result<Vec<u8>> {
    let pad = encrypted && requested && message.edns.is_some();
    if !pad && !has_padding(message) {
        return Ok(message.to_vec()?);
    }
    let mut normalized = message.clone();
    strip_padding(&mut normalized);
    let bytes = normalized.to_vec()?;
    if !pad || bytes.len().saturating_add(4) > limit {
        return Ok(bytes);
    }
    let with_header = bytes.len() + 4;
    let length = ((block - with_header % block) % block).min(limit - with_header);
    normalized
        .edns
        .as_mut()
        .expect("EDNS checked")
        .options_mut()
        .insert(EdnsOption::Unknown(12, vec![0; length]));
    Ok(normalized.to_vec()?)
}

#[derive(Clone, Copy, Default)]
pub struct Padding {
    pub requested: bool,
}

impl Padding {
    pub fn from_query(query: &Message) -> Self {
        Self {
            requested: has_padding(query),
        }
    }
    pub fn encode_response(self, message: &Message, encrypted: bool) -> Result<Vec<u8>> {
        encode_hop(message, encrypted, self.requested, 468, MAX_MESSAGE)
    }
}

pub fn encode_upstream(message: &Message, encrypted: bool) -> Result<Vec<u8>> {
    encode_hop(message, encrypted, has_padding(message), 128, MAX_MESSAGE)
}

pub(crate) fn normalize_query_flags(query: &mut Message) {
    query.metadata.authoritative = false;
    query.metadata.recursion_available = false;
    query.metadata.authentic_data = false;
    if let Some(edns) = &mut query.edns {
        edns.flags_mut().z = 0;
    }
}

pub fn canonical_work_key(query: &Message) -> Option<Vec<u8>> {
    if query.queries.len() != 1
        || query.queries[0].query_class() != DNSClass::IN
        || query.signature.is_some()
        || !edns_within(query, &[EdnsCode::Subnet, EdnsCode::Padding])
    {
        return None;
    }
    let mut normalized = query.clone();
    normalize_query_flags(&mut normalized);
    normalized.metadata.id = 0;
    normalized.queries[0].set_name(query.queries[0].name().to_lowercase());
    if has_padding(&normalized) {
        strip_padding(&mut normalized);
        normalized
            .edns
            .as_mut()?
            .options_mut()
            .insert(EdnsOption::Unknown(12, vec![]));
    }
    normalized.to_vec().ok()
}

pub enum Request {
    Forward(Message),
    Reply(Message, Padding),
    Drop,
}

pub(crate) struct FastQuery<'a> {
    pub id: u16,
    pub rd: bool,
    pub ad: bool,
    pub cd: bool,
    pub qname_wire: &'a [u8],
    pub qtype: u16,
    pub qclass: u16,
    pub edns: bool,
    pub dnssec_ok: bool,
    pub udp_limit: usize,
    pub padding_requested: bool,
}

pub(crate) fn parse_fast_query(bytes: &[u8]) -> Option<FastQuery<'_>> {
    if bytes.len() < 12 || bytes.len() > MAX_MESSAGE {
        return None;
    }
    if (bytes[2] & 0xFA) != 0 || (bytes[3] & 0x0F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
    let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
    let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);
    if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > 1 {
        return None;
    }

    let qname_start = 12usize;
    let mut pos = qname_start;
    loop {
        let len = *bytes.get(pos)?;
        if len > 63 {
            return None;
        }
        pos += 1;
        if len == 0 {
            if pos - qname_start > 255 {
                return None;
            }
            break;
        }
        let label_len = usize::from(len);
        let label = bytes.get(pos..pos + label_len)?;
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
        {
            return None;
        }
        pos += label_len;
        if pos - qname_start > 255 {
            return None;
        }
    }
    let qname_wire = &bytes[qname_start..pos];
    if pos + 4 > bytes.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    let qclass = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
    pos += 4;
    if qclass != 1 || matches!(qtype, 251 | 252 | 255) {
        return None;
    }

    let (edns, dnssec_ok, udp_limit, padding_requested) = if arcount == 0 {
        if pos != bytes.len() {
            return None;
        }
        (false, false, 512, false)
    } else {
        if pos + 11 > bytes.len()
            || bytes[pos] != 0
            || u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) != 41
            || bytes[pos + 5] != 0
            || bytes[pos + 6] != 0
        {
            return None;
        }
        let udp_payload = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]);
        let dnssec_ok = (bytes[pos + 7] & 0x80) != 0;
        let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 9], bytes[pos + 10]]));
        pos += 11;
        if pos + rdlen != bytes.len() {
            return None;
        }
        let mut padding = false;
        while pos < bytes.len() {
            if pos + 4 > bytes.len() {
                return None;
            }
            let code = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            let opt_len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
            pos += 4;
            if pos + opt_len > bytes.len() {
                return None;
            }
            match code {
                11 => {
                    if opt_len != 0 && opt_len != 2 {
                        return None;
                    }
                }
                12 => {
                    if padding {
                        return None;
                    }
                    padding = true;
                }
                _ => return None,
            }
            pos += opt_len;
        }
        (
            true,
            dnssec_ok,
            usize::from(udp_payload.clamp(512, MAX_UDP_PAYLOAD)),
            padding,
        )
    };

    Some(FastQuery {
        id: u16::from_be_bytes([bytes[0], bytes[1]]),
        rd: (bytes[2] & 0x01) != 0,
        ad: (bytes[3] & 0x20) != 0,
        cd: (bytes[3] & 0x10) != 0,
        qname_wire,
        qtype,
        qclass,
        edns,
        dnssec_ok,
        udp_limit,
        padding_requested,
    })
}

pub(crate) fn has_tcp_keepalive(bytes: &[u8]) -> bool {
    Message::read(&mut BinDecoder::new(bytes))
        .ok()
        .and_then(|message| message.edns)
        .is_some_and(|edns| edns.option(EdnsCode::Keepalive).is_some())
}

pub fn decode(bytes: &[u8]) -> Result<Message> {
    ensure!(bytes.len() <= MAX_MESSAGE, "DNS message too large");
    let mut decoder = BinDecoder::new(bytes);
    let message = Message::read(&mut decoder)?;
    ensure!(decoder.is_empty(), "trailing bytes after DNS message");
    if message.edns.is_some() {
        crate::ecs::validate_wire(bytes)?;
    }
    Ok(message)
}

pub fn request(bytes: &[u8]) -> Request {
    request_from_decoded(bytes, decode(bytes).ok())
}

pub(crate) fn request_from_decoded(bytes: &[u8], query: Option<Message>) -> Request {
    let query = match query {
        Some(query) => query,
        None => {
            let Ok(header) = Header::read(&mut BinDecoder::new(bytes)) else {
                return Request::Drop;
            };
            if header.message_type == MessageType::Response {
                return Request::Drop;
            }
            return Request::Reply(
                Message::error_msg(header.id, header.op_code, ResponseCode::FormErr),
                Padding::default(),
            );
        }
    };
    if query.message_type != MessageType::Query {
        return Request::Drop;
    }
    let error = if query.op_code != OpCode::Query {
        Some(ResponseCode::NotImp)
    } else if query.queries.len() != 1
        || query.truncation
        || query.response_code != ResponseCode::NoError
    {
        Some(ResponseCode::FormErr)
    } else if query.signature.is_some()
        || query
            .additionals
            .iter()
            .any(|rr| rr.record_type() == RecordType::SIG)
        || matches!(
            query.queries[0].query_type(),
            RecordType::AXFR | RecordType::IXFR | RecordType::ANY
        )
    {
        Some(ResponseCode::Refused)
    } else if !query.answers.is_empty()
        || !query.authorities.is_empty()
        || !query.additionals.is_empty()
    {
        Some(ResponseCode::FormErr)
    } else if query.edns.as_ref().is_some_and(|edns| edns.version() != 0) {
        Some(ResponseCode::BADVERS)
    } else {
        None
    };
    match error {
        Some(code) => Request::Reply(error_response(&query, code), Padding::from_query(&query)),
        None => {
            let mut query = query;
            strip_tcp_keepalive(&mut query);
            Request::Forward(query)
        }
    }
}

pub fn error_response(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.id, query.op_code, code);
    response
        .queries
        .extend(query.queries.iter().take(1).cloned());
    response.metadata.recursion_desired = query.recursion_desired;
    response.metadata.checking_disabled = query.checking_disabled;
    response.metadata.recursion_available = true;
    response.edns = reply_edns(query);
    response
}

pub fn matches_response(query: &Message, response: &Message) -> bool {
    response.message_type == MessageType::Response
        && response.id == query.id
        && response.op_code == query.op_code
        && response.queries == query.queries
        && response.signature.is_none()
        && crate::ecs::response_matches(query, response)
}

pub fn udp_limit(query: &Message) -> usize {
    query
        .edns
        .as_ref()
        .map_or(512, |edns| edns.max_payload().clamp(512, MAX_UDP_PAYLOAD)) as usize
}

pub fn encode_udp(response: &Message, limit: usize) -> Result<Vec<u8>> {
    let bytes = encode_hop(response, false, false, 468, limit)?;
    if bytes.len() <= limit {
        return Ok(bytes);
    }
    let mut truncated = error_response(response, response.response_code);
    crate::ecs::set_subnet(&mut truncated, crate::ecs::subnet(response));
    truncated.metadata.truncation = true;
    if let Some(edns) = &mut truncated.edns {
        for option in extended_errors(response) {
            edns.options_mut().insert(option);
        }
    }
    let mut bytes = truncated.to_vec()?;
    if bytes.len() > limit
        && let Some(edns) = &mut truncated.edns
    {
        edns.options_mut().remove(EdnsCode::Unknown(15));
        bytes = truncated.to_vec()?;
    }
    ensure!(
        bytes.len() <= limit,
        "truncated response exceeds UDP budget"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};

    pub fn query() -> Message {
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::A,
        ));
        query
    }

    #[test]
    fn padding_is_per_hop_bounded_and_never_removes_answers() {
        let mut q = query();
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![77; 19]));
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![3; 8]));
        q.edns = Some(edns);
        let mut r = error_response(&q, ResponseCode::NoError);
        r.edns = q.edns.clone();
        let padded = Padding::from_query(&q).encode_response(&r, true).unwrap();
        assert_eq!(padded.len() % 468, 0);
        let decoded = decode(&padded).unwrap();
        assert_eq!(decoded.id, q.id);
        assert_eq!(
            decoded.edns.as_ref().unwrap().option(EdnsCode::from(10)),
            q.edns.as_ref().unwrap().option(EdnsCode::from(10))
        );
        let plain = Padding::from_query(&q).encode_response(&r, false).unwrap();
        assert!(!has_padding(&decode(&plain).unwrap()));
        let mut base = r.clone();
        strip_padding(&mut base);
        let base_len = base.to_vec().unwrap().len();
        for spare in 0..10 {
            let bytes = encode_hop(&r, true, true, 468, base_len + spare).unwrap();
            assert!(bytes.len() <= base_len + spare);
            let answer = decode(&bytes).unwrap();
            assert_eq!(answer.answers, r.answers);
            assert!(!answer.truncation);
            assert_eq!(has_padding(&answer), spare >= 4);
        }
        assert_eq!(
            encode_hop(&q, true, true, 128, MAX_MESSAGE).unwrap().len() % 128,
            0
        );
        assert!(!has_padding(
            &decode(&encode_hop(&r, true, false, 468, MAX_MESSAGE).unwrap()).unwrap()
        ));
        let bare = query();
        assert!(
            decode(&encode_hop(&bare, true, true, 468, MAX_MESSAGE).unwrap())
                .unwrap()
                .edns
                .is_none()
        );
    }

    #[test]
    fn encrypted_padding_is_bounded_by_message_size_not_udp_payload() {
        use hickory_proto::rr::{RData, Record, rdata::A};
        let mut q = query();
        let mut edns = Edns::new();
        edns.set_max_payload(512);
        edns.options_mut().insert(EdnsOption::Unknown(12, vec![]));
        q.edns = Some(edns);
        let mut response = error_response(&q, ResponseCode::NoError);
        response.edns = q.edns.clone();
        for _ in 0..40 {
            response.add_answer(Record::from_rdata(
                q.queries[0].name().clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            ));
        }
        let padded = Padding::from_query(&q)
            .encode_response(&response, true)
            .unwrap();
        assert!(padded.len() > 512);
        assert_eq!(padded.len() % 468, 0);
        assert!(has_padding(&decode(&padded).unwrap()));
    }

    #[test]
    fn work_key_ignores_response_flags_and_preserves_edns_parameters() {
        let mut q = query();
        let bare = canonical_work_key(&q).unwrap();
        q.edns = Some(Edns::new());
        let key = canonical_work_key(&q).unwrap();
        assert_ne!(key, bare);
        q.metadata.authoritative = true;
        q.metadata.recursion_available = true;
        q.metadata.authentic_data = true;
        q.edns.as_mut().unwrap().flags_mut().z = 0x4567;
        assert_eq!(canonical_work_key(&q).unwrap(), key);
        q.edns.as_mut().unwrap().set_max_payload(4096);
        assert_ne!(canonical_work_key(&q).unwrap(), key);
    }

    #[test]
    fn work_key_ignores_padding_payload_but_preserves_intent_and_edns_boundary() {
        let mut a = query();
        a.edns = Some(Edns::new());
        let no_padding = canonical_work_key(&a).unwrap();
        a.edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(12, vec![]));
        let padded = canonical_work_key(&a).unwrap();
        assert_ne!(no_padding, padded);
        a.edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(12, vec![42; 201]));
        assert_eq!(canonical_work_key(&a).unwrap(), padded);
        for code in [10, 65001] {
            let mut other = a.clone();
            other
                .edns
                .as_mut()
                .unwrap()
                .options_mut()
                .insert(EdnsOption::Unknown(code, vec![0; 8]));
            assert!(canonical_work_key(&other).is_none());
        }
    }

    #[test]
    fn validates_queries_and_rejects_trailing_bytes() {
        let mut q = query();
        assert!(matches!(request(&q.to_vec().unwrap()), Request::Forward(_)));
        q.metadata.op_code = OpCode::Update;
        assert!(
            matches!(request(&q.to_vec().unwrap()), Request::Reply(r, _) if r.response_code == ResponseCode::NotImp)
        );
        q.metadata.op_code = OpCode::Query;
        q.queries.push(q.queries[0].clone());
        assert!(
            matches!(request(&q.to_vec().unwrap()), Request::Reply(r, _) if r.response_code == ResponseCode::FormErr)
        );
        let mut bytes = query().to_vec().unwrap();
        bytes.push(0);
        assert!(
            matches!(request(&bytes), Request::Reply(r, _) if r.response_code == ResponseCode::FormErr)
        );
        assert!(matches!(request(&[0, 1]), Request::Drop));
    }

    #[test]
    fn response_correlation_checks_identity_and_question() {
        let q = query();
        let mut r = error_response(&q, ResponseCode::NoError);
        assert!(matches_response(&q, &r));
        r.metadata.id += 1;
        assert!(!matches_response(&q, &r));
        r.metadata.id = q.id;
        r.queries[0].set_query_type(RecordType::AAAA);
        assert!(!matches_response(&q, &r));
    }

    #[test]
    fn rejects_transfers_and_negotiates_edns_version() {
        let mut q = query();
        q.queries[0].set_query_type(RecordType::AXFR);
        assert!(
            matches!(request(&q.to_vec().unwrap()), Request::Reply(r, _) if r.response_code == ResponseCode::Refused)
        );
        q.queries[0].set_query_type(RecordType::A);
        let mut edns = Edns::new();
        edns.set_version(1);
        q.edns = Some(edns);
        let Request::Reply(r, _) = request(&q.to_vec().unwrap()) else {
            panic!("expected BADVERS")
        };
        let decoded = decode(&r.to_vec().unwrap()).unwrap();
        assert_eq!(u16::from(decoded.response_code), 16);
        assert_eq!(decoded.edns.unwrap().version(), 0);
    }

    #[test]
    fn edns_payload_is_bounded_and_oversize_answers_remain_decodable() {
        use hickory_proto::rr::{RData, Record, rdata::A};
        let mut q = query();
        assert_eq!(udp_limit(&q), 512);
        let mut edns = Edns::new();
        edns.set_max_payload(4096).set_dnssec_ok(true);
        q.edns = Some(edns);
        q.metadata.checking_disabled = true;
        assert_eq!(udp_limit(&q), 1232);
        let mut response = error_response(&q, ResponseCode::NoError);
        for _ in 0..100 {
            response.add_answer(Record::from_rdata(
                q.queries[0].name().clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            ));
        }
        let bytes = encode_udp(&response, udp_limit(&q)).unwrap();
        let truncated = decode(&bytes).unwrap();
        assert!(bytes.len() <= 1232);
        assert!(truncated.truncation);
        assert_eq!(truncated.queries, q.queries);
        assert!(truncated.checking_disabled);
        assert!(truncated.edns.unwrap().flags().dnssec_ok);
    }

    #[test]
    fn a_truncated_reply_keeps_extended_errors_that_fit() {
        use hickory_proto::rr::{RData, Record, rdata::A};
        let mut q = query();
        q.edns = Some(Edns::new());
        let mut response = error_response(&q, ResponseCode::NoError);
        for _ in 0..100 {
            response.add_answer(Record::from_rdata(
                q.queries[0].name().clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            ));
        }
        let blocked = EdnsOption::Unknown(15, vec![0, 15]);
        let mut detailed = response.clone();
        detailed
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(blocked.clone());
        let truncated = decode(&encode_udp(&detailed, 512).unwrap()).unwrap();
        assert!(truncated.truncation);
        assert_eq!(extended_errors(&truncated), vec![blocked]);
        let mut long = response;
        long.edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(
                15,
                [&[0, 15][..], &[b'x'; 600]].concat(),
            ));
        let truncated = decode(&encode_udp(&long, 512).unwrap()).unwrap();
        assert!(truncated.truncation);
        assert!(extended_errors(&truncated).is_empty());
    }
}
