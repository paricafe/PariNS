---
name: formal-verify-subscriptions
description: "Formally verify PariNS filter subscription catalog durability authority, objects-before-catalog ordering, dual-version current/previous root retention, WorkPin GC protection, CommittedUncertain reconciliation gates, and worker commit revision fencing. Use when modifying src/filter_subscriptions/store.rs, src/filter_subscriptions/service.rs, or src/filter_subscriptions/service/operations.rs."
---

# Formal verification for filter subscription catalog durability and dual-version authority

This skill guards the PariNS filter subscription storage engine and coordinator against publishing catalog references to un-synced objects, corrupting catalog authority on pre-rename failures, garbage-collecting `CommittedUncertain` histories or in-flight `WorkPin` objects, dropping rollback `previous` roots under disk pressure, and committing stale worker results after concurrent config or content changes.

- **Sync commit**: `ca7369239de644917eaa0b00b9a5c9a5cb3723aa`
- **Model files**:
  - `formal/filter_subscriptions/SubscriptionCatalog.tla`
  - `formal/filter_subscriptions/SubscriptionCatalog.cfg` (compact 92-state model for chart output)
  - `formal/filter_subscriptions/SubscriptionCatalog_stress.cfg` (61,270-state multi-source, multi-object model)
  - `formal/filter_subscriptions/SubscriptionCatalog.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/filter_subscriptions/store.rs`: `Store::{open_preserving, install_object, pin, commit_batch_with_check, commit_catalog_with_check, reconcile_sync, collect_preserving, collect_orphans, set_config}`, `WorkPin`, `CommitOutcome`
- `src/filter_subscriptions/service.rs`: `Service::{open, thaw, prepare_config_from_source, publish_config, sync_roots, observe_store}`
- `src/filter_subscriptions/service/operations.rs`: `Service::{begin, execute, fetch_source, commit, fail}`

If git shows changes in those files since `ca7369239de644917eaa0b00b9a5c9a5cb3723aa` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Objects durable before catalog references (`InvObjectsBeforeCatalog`).** Every object hash referenced by `catalog.records` (in memory or on disk) exists on disk in `objects/`. Breaking this leaves published filter configurations pointing at missing files after a crash or reload.
2. **Durable catalog integrity (`InvDurableCatalogIntegrity`).** Whenever `store.uncertain` is clear, in-memory `catalog` equals durable `catalog.json` across write/rename faults and process restarts. Breaking this causes memory/disk split-brain where lookups use unpersisted sources or validators.
3. **Uncertainty blocks mutations and GC (`InvUncertainBlocksMutationsAndGC`).** After a `CommittedUncertain` post-rename directory sync failure, all mutating operations and garbage collection remain blocked until `reconcile_sync` succeeds. Breaking this deletes previous fallback objects before directory metadata is durable.
4. **Dual-version root retention (`InvDualVersionRootsPreserved`).** Prepared objects for both `current` and rollback `previous` configured sources survive `collect_preserving` and `collect_orphans` even under disk pressure. Breaking this makes `POST /api/config/rollback` fail with missing subscription material.
5. **Pinned objects never collected (`InvPinnedObjectsNeverCollected`).** Active `WorkPin`s held while a background worker downloads or compiles without the store mutex protect target objects from concurrent garbage collection. Breaking this deletes in-use source files before `Service::commit`.
6. **Worker commit freshness (`InvWorkerCommitFreshness`).** `Service::commit` succeeds only when both `config_revision` and `content_revision` match what `begin` observed. Breaking this silently overwrites newer configurations or catalog generations with stale worker results.

## Scope, bounds, and assumptions

- **Checked**: objects-before-catalog durability, atomic rename vs `CommittedUncertain` post-rename sync recovery, `reconcile_sync`, crash/reopen reload from `catalog.json`, `WorkPin` lifecycle across unlocked async work, dual-version `current`/`previous` root preservation under GC, and optimistic `(config_revision, content_revision)` commit guards.
- **Bounds**: compact config models `Sources = {"f1"}, Objects = {"o1", "o2"}, MAX_CFG = 2, MAX_CREV = 2` (92 states); stress config models `Sources = {"f1", "f2"}, Objects = {"o1", "o2", "o3"}, MAX_CFG = 3, MAX_CREV = 4` (61,270 states).
- **Abstracted or left to Rust tests**: HTTP conditional download / `ETag` handling (`src/filter_subscriptions/download.rs`), rule parsing memory caps and derived index compilation (`src/filter_subscriptions/material.rs`), and quota byte math (`target_fits`, `PREPARED_TTL`) are verified by Rust tests in `src/filter_subscriptions/store_tests.rs` and `src/filter_subscriptions/service/tests.rs`.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/filter_subscriptions/SubscriptionCatalog.tla` using `formal/filter_subscriptions/SubscriptionCatalog.cfg` and view module `formal/filter_subscriptions/SubscriptionCatalog.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/filter_subscriptions/SubscriptionCatalog.tla` using `formal/filter_subscriptions/SubscriptionCatalog_stress.cfg` to verify multi-source, multi-object, and expanded revision interleavings.

Also run the Rust filter subscription tests when verifying code edits:

```sh
cargo test --locked --lib filter_subscriptions
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against `src/filter_subscriptions/store.rs`, `src/filter_subscriptions/service.rs`, and `src/filter_subscriptions/service/operations.rs`:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the user harm in plain words before modifying product code.
   - **Modeling error or drift**: a step cannot occur in the current Rust code (for example, `Store` locking or `WorkPin` retention rules changed). Follow `/maintain-formal-verification-skill` to update `formal/filter_subscriptions/SubscriptionCatalog.tla`, prove the updated model catches a matching scratch break, then advance the sync commit above.
