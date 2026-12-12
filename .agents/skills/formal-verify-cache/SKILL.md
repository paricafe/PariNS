---
name: formal-verify-cache
description: "Formally verify changes to PariNS DNS cache epoch fencing, cache instance replacement, reader Arc drop byte accounting, and positive/negative budget isolation. Use when modifying src/cache.rs, src/cache/decision.rs, Cache generation replacement in src/resolver.rs, or /api/cache/invalidate in src/manage/mod.rs."
---

# Formal verification for cache fencing and budget isolation

This skill guards the PariNS cache against stale-epoch or stale-generation admissions, budget overflows across lock boundaries, byte-accounting drift from pinned external readers, cross-partition eviction between positive and negative answers, and stale management invalidation tokens.

- **Sync commit**: `ca7369239de644917eaa0b00b9a5c9a5cb3723aa`
- **Model files**:
  - `formal/cache/CacheFencingBudget.tla`
  - `formal/cache/CacheFencingBudget.cfg` (compact 434-state model for chart output)
  - `formal/cache/CacheFencingBudget_stress.cfg` (multi-key, multi-charge `{1, 2}`, concurrent direct admission model)
  - `formal/cache/CacheFencingBudget.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/cache.rs`: `Entry::drop`, `Partition::fits_after_eviction`, `Cache::{identity, epoch, invalidation_token, remove, evict, lookup_inner, admit, admit_failure, place, invalidate}`
- `src/cache/decision.rs`: `DecisionReason`, `StoreOutcome`
- `src/resolver.rs`: `Generation`, `Resolver::{replace_cache, resolve_inner}`, `Exchange::run`
- `src/manage/mod.rs`: `/api/cache/invalidate` handler checking `cache.invalidation_token() == input.cache_token`

If git shows changes in those files since `ca7369239de644917eaa0b00b9a5c9a5cb3723aa` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Epoch and generation fencing (`InvNoPreInvalidationAdmission`).** No resident cache entry originates from an earlier invalidation epoch or a retired `Cache` generation. Breaking this resurrects poisoned or invalidated answers sent before a flush or config change.
2. **Partition budgets stay within limits (`InvBudgetWithinLimits`).** Positive and negative partitions stay within `max_entries` (for resident LRU entries) and `max_bytes` (for resident plus evicted-but-pinned entries). Breaking this breaches memory bounds under high concurrency.
3. **Deferred reader drop byte accounting matches (`InvChargeAccountingExact`).** Partition byte charges equal the sum of resident entry charges plus any evicted or invalidated entries still held outside the shard lock by an active reader (`Arc<Entry>`). Breaking this leaks byte capacity until OOM or undercounts memory usage.
4. **Positive and negative budgets stay isolated (`InvPartitionIsolation`).** Admitting a negative or SERVFAIL entry never evicts an unrelated key's positive entry. Breaking this allows negative/NXDOMAIN floods to evict hot positive answers.
5. **Cross-instance invalidation tokens are rejected (`InvCrossInstanceTokenRejected`).** A management `cache_token` captured from an old `Cache` instance cannot invalidate a replacement `Cache` instance created by `Resolver::replace_cache`. Breaking this lets stale HTTP/retry calls wipe a newly configured cache.

## Scope, bounds, and assumptions

- **Checked**: single shard shared by 2 symbolic keys (`"k1"`, `"k2"`), positive and negative partitions (`lruPos`, `lruNeg`), `fits_after_eviction` checking unpinned `Arc::strong_count == 2` capacity before eviction, LRU-tail eviction including evicted-but-pinned `Arc<Entry>` deferrals (`Entry::drop`), `admit_failure` deferral against fresh positive entries, `Cache::invalidate` epoch increment, `Resolver::replace_cache` generation increment, and management `cache_token` validation.
- **Bounds**: compact config uses `MAX_POS_ENTRIES = 1, MAX_NEG_ENTRIES = 1, MAX_POS_BYTES = 1, MAX_NEG_BYTES = 1, MAX_EPOCH = 1, MAX_GEN = 2`; stress config uses `MAX_POS_ENTRIES = 2, MAX_NEG_ENTRIES = 2, MAX_POS_BYTES = 3, MAX_NEG_BYTES = 2, MAX_EPOCH = 2, MAX_GEN = 2` with variable charges `{1, 2}` and concurrent direct admissions.
- **Abstracted or left to Rust tests**: ECS scope overlap (`scopes_overlap`), `sharing::Table` learning/revocation, multi-shard BTreeMap lock ordering in `Cache::invalidate`, and snapshot persistence (`src/cache/persistence.rs`) are verified by Rust integration tests under `tests/cache*.rs` and `src/cache/tests/`.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/cache/CacheFencingBudget.tla` using `formal/cache/CacheFencingBudget.cfg` and view module `formal/cache/CacheFencingBudget.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/cache/CacheFencingBudget.tla` using `formal/cache/CacheFencingBudget_stress.cfg` to verify multi-entry, variable-charge, and concurrent-admission interleavings.

Also run the Rust cache tests when verifying code edits:

```sh
cargo test --locked --lib cache::tests
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against `src/cache.rs`, `src/resolver.rs`, and `src/manage/mod.rs`:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the user harm in plain words before modifying product code.
   - **Modeling error or drift**: a step cannot occur in the current Rust code (for example, `place()` or `admit()` guards changed). Follow `/maintain-formal-verification-skill` to update `formal/cache/CacheFencingBudget.tla` so atomic shard-lock steps match the code, prove the updated model catches a matching scratch break, then advance the sync commit above.
