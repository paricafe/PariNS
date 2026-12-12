//! Property-based invariants for cache budgets, updater contracts, and config classification.

use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, SOA},
    },
};
use ipnet::IpNet;
use parins::{
    cache::{Cache, DecisionReason, Failure},
    config::{CacheConfig, ChangeImpact, Config},
    ecs::Scope,
    protocol,
    update::contract::{
        Artifact, ContractError, INSTALL_CONTRACT, MAX_BINARY_BYTES, Manifest, REPOSITORY,
        SUPPORTED_TARGETS, UpgradeMode, Version, valid_sha256,
    },
};
use proptest::prelude::*;

#[derive(Clone, Debug)]
enum CacheOp {
    InsertPositive {
        key_idx: usize,
        ttl: u32,
        scope_idx: usize,
    },
    InsertNegative {
        key_idx: usize,
        ttl: u32,
    },
    InsertFailure {
        key_idx: usize,
        stale_fallback: bool,
    },
    StaleEpochInsert {
        key_idx: usize,
        delta: u64,
    },
    Lookup {
        key_idx: usize,
        advance_secs: u64,
        allow_stale: bool,
    },
    InvalidateName {
        key_idx: usize,
    },
    InvalidateGlobal,
}

fn cache_op_strategy() -> impl Strategy<Value = CacheOp> {
    prop_oneof![
        4 => (0usize..6, 1u32..120, 0usize..3).prop_map(|(key_idx, ttl, scope_idx)| {
            CacheOp::InsertPositive {
                key_idx,
                ttl,
                scope_idx,
            }
        }),
        3 => (0usize..6, 1u32..120).prop_map(|(key_idx, ttl)| CacheOp::InsertNegative {
            key_idx,
            ttl,
        }),
        2 => (0usize..6, any::<bool>()).prop_map(|(key_idx, stale_fallback)| {
            CacheOp::InsertFailure {
                key_idx,
                stale_fallback,
            }
        }),
        2 => (0usize..6, 1u64..3).prop_map(|(key_idx, delta)| CacheOp::StaleEpochInsert {
            key_idx,
            delta,
        }),
        3 => (0usize..6, 0u64..15, any::<bool>()).prop_map(|(key_idx, advance_secs, allow_stale)| {
            CacheOp::Lookup {
                key_idx,
                advance_secs,
                allow_stale,
            }
        }),
        1 => (0usize..6).prop_map(|key_idx| CacheOp::InvalidateName { key_idx }),
        1 => Just(CacheOp::InvalidateGlobal),
    ]
}

fn dns_query(key_idx: usize) -> Message {
    let domain = format!("k{key_idx}.example.test.");
    let mut query = Message::new(key_idx as u16 + 1, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii(domain).unwrap(),
        RecordType::A,
    ));
    query
}

fn positive_reply(query: &Message, key_idx: usize, ttl: u32) -> Message {
    let mut reply = protocol::error_response(query, ResponseCode::NoError);
    reply.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        ttl,
        RData::A(A(Ipv4Addr::new(192, 0, 2, (key_idx + 1) as u8))),
    ));
    reply
}

fn negative_reply(query: &Message, ttl: u32) -> Message {
    let mut reply = protocol::error_response(query, ResponseCode::NXDomain);
    let zone = Name::from_ascii("example.test.").unwrap();
    let ns = Name::from_ascii("ns.example.test.").unwrap();
    let admin = Name::from_ascii("hostmaster.example.test.").unwrap();
    reply.add_authority(Record::from_rdata(
        zone,
        ttl,
        RData::SOA(SOA::new(ns, admin, 1, 60, 60, 60, ttl)),
    ));
    reply
}

fn scope_for(idx: usize) -> Scope {
    match idx {
        0 => Scope::NoEcs,
        1 => Scope::Network("192.0.2.0/24".parse::<IpNet>().unwrap()),
        _ => Scope::ExactSource("198.51.100.7/32".parse::<IpNet>().unwrap()),
    }
}

fn assert_cache_budget_invariants(cache: &Cache) {
    let snap = cache.snapshot();
    let diag = cache.diagnostics_snapshot();
    let shards = diag["capacity"]["shards"].as_array().unwrap();
    let mut pos_entries = 0u64;
    let mut neg_entries = 0u64;
    let mut pos_max_entries = 0u64;
    let mut neg_max_entries = 0u64;
    let mut total_bytes = 0u64;
    for shard in shards {
        let pos = &shard["positive"];
        let neg = &shard["negative"];
        let pe = pos["entries"].as_u64().unwrap();
        let pm = pos["max_entries"].as_u64().unwrap();
        let pb = pos["bytes"].as_u64().unwrap();
        let pbm = pos["max_bytes"].as_u64().unwrap();
        let ne = neg["entries"].as_u64().unwrap();
        let nm = neg["max_entries"].as_u64().unwrap();
        let nb = neg["bytes"].as_u64().unwrap();
        let nbm = neg["max_bytes"].as_u64().unwrap();
        assert!(pe <= pm, "positive shard entries {pe} exceeded cap {pm}");
        assert!(pb <= pbm, "positive shard bytes {pb} exceeded cap {pbm}");
        assert!(ne <= nm, "negative shard entries {ne} exceeded cap {nm}");
        assert!(nb <= nbm, "negative shard bytes {nb} exceeded cap {nbm}");
        pos_entries += pe;
        pos_max_entries += pm;
        neg_entries += ne;
        neg_max_entries += nm;
        total_bytes += pb + nb;
    }
    assert_eq!(pos_entries, snap["positive_entries"].as_u64().unwrap());
    assert_eq!(neg_entries, snap["negative_entries"].as_u64().unwrap());
    assert_eq!(pos_entries + neg_entries, snap["entries"].as_u64().unwrap());
    assert!(pos_entries <= pos_max_entries);
    assert!(neg_entries <= neg_max_entries);
    assert_eq!(total_bytes, snap["bytes"].as_u64().unwrap());
    assert!(total_bytes <= snap["max_bytes"].as_u64().unwrap());
}

fn hex_of(seed: u8, len: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(len);
    for i in 0..len {
        out.push(HEX[((seed as usize).wrapping_add(i)) % 16] as char);
    }
    out
}

fn sample_manifest(version: Version, seed: u8, size: u64) -> Manifest {
    let tag = format!("v{version}");
    let artifacts = SUPPORTED_TARGETS
        .iter()
        .enumerate()
        .map(|(i, target)| {
            let arch = target.split('-').next().unwrap();
            Artifact {
                target: (*target).to_owned(),
                name: format!("parins-{tag}-linux-{arch}.bin"),
                size,
                sha256: hex_of(seed.wrapping_add(i as u8), 64),
            }
        })
        .collect();
    Manifest {
        schema: 1,
        repository: REPOSITORY.to_owned(),
        version: version.to_string(),
        tag,
        source_commit: hex_of(seed, 40),
        update_protocol: 1,
        install_contract: INSTALL_CONTRACT.to_owned(),
        min_helper_protocol: 7,
        durable_contract_epoch: 1,
        runtime_database_format: 1,
        cache_snapshot_format: 1,
        cache_semantics: 1,
        upgrade_mode: UpgradeMode::InPlace,
        artifacts,
    }
}

#[derive(Clone, Debug)]
struct ConfigKnobs {
    check_interval_hours: u16,
    auto_check: bool,
    subscriptions_enabled: bool,
    max_ttl_secs: u32,
    max_entries: usize,
    max_inflight: usize,
    query_timeout_ms: u64,
}

fn knobs_strategy() -> impl Strategy<Value = ConfigKnobs> {
    (
        1u16..=168,
        any::<bool>(),
        any::<bool>(),
        60u32..=86_400,
        64usize..=1024,
        1usize..=1024,
        50u64..=5_000,
    )
        .prop_map(
            |(
                check_interval_hours,
                auto_check,
                subscriptions_enabled,
                max_ttl_secs,
                max_entries,
                max_inflight,
                query_timeout_ms,
            )| ConfigKnobs {
                check_interval_hours,
                auto_check,
                subscriptions_enabled,
                max_ttl_secs,
                max_entries,
                max_inflight,
                query_timeout_ms,
            },
        )
}

fn build_config(knobs: &ConfigKnobs) -> Config {
    let mut cfg = Config::parse(include_str!("../parins.example.toml")).unwrap();
    cfg.updates.check_interval_hours = knobs.check_interval_hours;
    cfg.updates.auto_check = knobs.auto_check;
    cfg.filter_subscriptions.enabled = knobs.subscriptions_enabled;
    cfg.cache.max_ttl_secs = knobs.max_ttl_secs;
    cfg.cache.max_entries = knobs.max_entries;
    cfg.max_inflight = knobs.max_inflight;
    cfg.query_timeout_ms = knobs.query_timeout_ms;
    cfg.validate().unwrap();
    cfg
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn cache_budgets_and_epoch_fencing_hold_across_arbitrary_operation_sequences(
        max_entries in 4usize..=16,
        max_bytes in 1024usize..=16384,
        shards in 1usize..=2,
        negative_percent in 20u8..=60,
        max_variants in 1usize..=3,
        ops in prop::collection::vec(cache_op_strategy(), 1..=40),
    ) {
        let cfg = CacheConfig {
            max_entries,
            max_bytes,
            shards,
            negative_percent,
            max_variants: max_variants.min(max_entries),
            servfail_ttl_secs: 30,
            ..CacheConfig::default()
        };
        let cache = Cache::new(cfg);

        let mut now = Instant::now();
        let mut last_epoch = cache.epoch();
        for op in ops {
            match op {
                CacheOp::InsertPositive { key_idx, ttl, scope_idx } => {
                    let q = dns_query(key_idx);
                    let r = positive_reply(&q, key_idx, ttl);
                    let epoch = cache.epoch();
                    let _ = cache.insert_decision_if_epoch(&q, &r, scope_for(scope_idx), now, epoch);
                }
                CacheOp::InsertNegative { key_idx, ttl } => {
                    let q = dns_query(key_idx);
                    let r = negative_reply(&q, ttl);
                    let epoch = cache.epoch();
                    let _ = cache.insert_decision_if_epoch(&q, &r, Scope::NoEcs, now, epoch);
                }
                CacheOp::InsertFailure { key_idx, stale_fallback } => {
                    let q = dns_query(key_idx);
                    let r = protocol::error_response(&q, ResponseCode::ServFail);
                    let epoch = cache.epoch();
                    let kind = if stale_fallback { Failure::StaleFallback } else { Failure::Final };
                    let _ = cache.insert_failure_if_epoch(&q, &r, Scope::NoEcs, now, epoch, kind);
                }
                CacheOp::StaleEpochInsert { key_idx, delta } => {
                    let q = dns_query(key_idx);
                    let r = positive_reply(&q, key_idx, 30);
                    let epoch = cache.epoch();
                    let stale = if delta == 1 && epoch > 0 { epoch - 1 } else { epoch + delta };
                    let before_entries = cache.snapshot()["entries"].as_u64().unwrap();
                    let decision = cache.insert_decision_if_epoch(&q, &r, Scope::NoEcs, now, stale);
                    prop_assert!(!decision.admitted());
                    prop_assert_eq!(decision.reason, Some(DecisionReason::EpochChanged));
                    prop_assert_eq!(cache.snapshot()["entries"].as_u64().unwrap(), before_entries);
                }
                CacheOp::Lookup { key_idx, advance_secs, allow_stale } => {
                    now += Duration::from_secs(advance_secs);
                    let q = dns_query(key_idx);
                    let _ = cache.lookup_with_decision(&q, None, now, allow_stale);
                }
                CacheOp::InvalidateName { key_idx } => {
                    let q = dns_query(key_idx);
                    let _ = cache.invalidate(Some(q.queries[0].name()), Some(RecordType::A), None);
                }
                CacheOp::InvalidateGlobal => {
                    let prev_epoch = cache.epoch();
                    let _ = cache.invalidate(None, None, None);
                    prop_assert_eq!(cache.epoch(), prev_epoch + 1);
                    let snap = cache.snapshot();
                    prop_assert_eq!(snap["entries"].as_u64().unwrap(), 0);
                    prop_assert_eq!(snap["bytes"].as_u64().unwrap(), 0);
                }
            }
            let current_epoch = cache.epoch();
            prop_assert!(current_epoch >= last_epoch);
            last_epoch = current_epoch;
            assert_cache_budget_invariants(&cache);
        }
    }

    #[test]
    fn update_contract_version_hash_and_manifest_invariants(
        a0 in 0u64..100, a1 in 0u64..100, a2 in 0u64..100,
        b0 in 0u64..100, b1 in 0u64..100, b2 in 0u64..100,
        seed in any::<u8>(),
        size in 64u64..=MAX_BINARY_BYTES,
    ) {
        let va = Version(a0, a1, a2);
        let vb = Version(b0, b1, b2);
        let va_text = va.to_string();
        let va_tag = format!("v{va}");
        let leading_zero = format!("01.{a1}.{a2}");
        prop_assert_eq!(Version::parse(&va_text), Ok(va));
        prop_assert_eq!(Version::parse_tag(&va_tag), Ok(va));
        prop_assert_eq!(va.cmp(&vb), (a0, a1, a2).cmp(&(b0, b1, b2)));
        prop_assert_eq!(Version::parse(&leading_zero), Err(ContractError::InvalidVersion));
        prop_assert_eq!(Version::parse_tag(&va_text), Err(ContractError::InvalidVersion));

        let good_hex = hex_of(seed, 64);
        let upper_hex = good_hex.to_uppercase();
        let non_hex = format!("z{}", &good_hex[1..]);
        prop_assert!(valid_sha256(&good_hex));
        prop_assert!(!valid_sha256(&upper_hex));
        prop_assert!(!valid_sha256(&good_hex[..63]));
        prop_assert!(!valid_sha256(&non_hex));

        let valid = sample_manifest(va, seed, size);
        prop_assert_eq!(valid.validate(), Ok(()));

        let mut bad_tag = valid.clone();
        bad_tag.tag = format!("v{}.{}.{}", a0, a1, a2.saturating_add(1));
        prop_assert_eq!(bad_tag.validate(), Err(ContractError::InvalidManifest));

        let mut small_artifact = valid.clone();
        small_artifact.artifacts[0].size = 63;
        prop_assert_eq!(small_artifact.validate(), Err(ContractError::InvalidManifest));

        let mut dup_target = valid;
        dup_target.artifacts[1].target = dup_target.artifacts[0].target.clone();
        prop_assert_eq!(dup_target.validate(), Err(ContractError::ReleaseIncomplete));
    }

    #[test]
    fn config_classify_change_respects_partition_lattice_and_symmetry(
        ka in knobs_strategy(),
        kb in knobs_strategy(),
        running in any::<bool>(),
    ) {
        let a = build_config(&ka);
        let b = build_config(&kb);
        prop_assert_eq!(a.classify_change(&a, running), ChangeImpact::UpdatesOnly);
        let ab = a.classify_change(&b, running);
        let ba = b.classify_change(&a, running);
        prop_assert_eq!(ab, ba);

        let restart_diff = ka.max_inflight != kb.max_inflight || ka.query_timeout_ms != kb.query_timeout_ms;
        let cache_diff = ka.max_ttl_secs != kb.max_ttl_secs || ka.max_entries != kb.max_entries;
        let hot_diff = ka.subscriptions_enabled != kb.subscriptions_enabled;

        let expected = if restart_diff {
            ChangeImpact::Restart
        } else if cache_diff || hot_diff {
            if running {
                ChangeImpact::Hot { replace_cache: cache_diff }
            } else {
                ChangeImpact::Restart
            }
        } else {
            ChangeImpact::UpdatesOnly
        };
        prop_assert_eq!(ab, expected);

        if matches!(a.classify_change(&b, true), ChangeImpact::Hot { .. }) {
            prop_assert_eq!(a.classify_change(&b, false), ChangeImpact::Restart);
        }
    }
}
