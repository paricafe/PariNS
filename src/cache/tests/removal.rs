use super::*;

#[test]
fn overlapping_and_expired_variants_rebuild_the_remaining_index_once() {
    let cache = Cache::new(CacheConfig {
        shards: 1,
        ..Default::default()
    });
    let now = Instant::now();
    let q = query("variants.test.");
    for i in 0..24 {
        let ttl = if i < 8 { 1 } else { 60 };
        let scope = network(&format!("10.0.{i}.0/24"));
        let result =
            cache.insert_refresh_if_epoch(&q, &answer(&q, i, ttl), scope, now, cache.epoch());
        assert!(result.admitted());
    }
    let before = bucket::INDEX_BUILDS.get();
    let later = now + Duration::from_secs(2);
    let replacement = network("10.0.8.0/21");
    let result =
        cache.insert_decision_if_epoch(&q, &answer(&q, 100, 60), replacement, later, cache.epoch());
    assert_eq!(result.outcome, StoreOutcome::Replaced);
    assert_eq!(cache.refresh_outcomes(), (0, 16));
    assert_eq!(bucket::INDEX_BUILDS.get() - before, 1);
    for i in 0..24 {
        let subnet = format!("10.0.{i}.0/24");
        let hit = cache.peek(&q, ecs(&subnet), later, false);
        let expected = match i {
            0..8 => None,
            8..16 => Some(replacement),
            _ => Some(network(&subnet)),
        };
        assert_eq!(hit.map(|h| h.scope), expected);
    }

    let before = bucket::INDEX_BUILDS.get();
    assert_eq!(cache.invalidate(None, None, None), 9);
    assert_eq!(bucket::INDEX_BUILDS.get(), before);
    assert_eq!(cache.refresh_outcomes(), (0, 24));
    assert_eq!(cache.snapshot()["bytes"], 0);
}

#[test]
fn eviction_rebuilds_a_long_stale_heap_prefix_and_keeps_exact_recency() {
    let cache = Cache::new(CacheConfig {
        shards: 1,
        max_entries: 256,
        negative_percent: 0,
        ..Default::default()
    });
    let now = Instant::now();
    let keys: Vec<_> = (0..256).map(|i| query(&format!("n{i}.test."))).collect();
    for q in &keys {
        insert(&cache, q, &answer(q, 1, 60), Scope::NoEcs, now);
    }
    for q in keys[..128].iter().chain(&keys[240..]) {
        assert!(get(&cache, q, None, now).is_some());
    }
    {
        let mut shard = cache.shards[0].write();
        let partition = &mut shard.partitions[0];
        let id = partition.peek_lru().unwrap();
        assert_eq!(partition.entries[&id].key, Key::of(&keys[128]).unwrap());
        // Stopping at the first untouched key would leave the tail stale.
        assert!(partition.heap.iter().all(|&Reverse((recorded, id))| {
            recorded == partition.entries[&id].accessed.load(Ordering::Relaxed)
        }));
    }
    let extra = query("new.test.");
    insert(&cache, &extra, &answer(&extra, 1, 60), Scope::NoEcs, now);
    assert_eq!(cache.snapshot()["evictions"], 1);
    assert!(cache.peek(&keys[128], None, now, false).is_none());
    assert!(cache.peek(&keys[129], None, now, false).is_some());
}
