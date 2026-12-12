---
name: formal-verify-config-tx
description: "Formally verify PariNS configuration transactions, Shared::mutation locking vs unlocked preparation, optimistic revision checks, hot-apply single-capture upgrades when DNS exits, and restart rollback or DNS retry generation consistency. Use when modifying src/manage/mod.rs, src/manage/runtime.rs, src/manage/observation.rs, src/manage/dns_retry.rs, or change classification in src/config.rs."
---

# Formal verification for configuration transactions and generation handover

This skill guards the PariNS management control plane against concurrent mutation permit overlaps, stale candidate commits (`RevisionChanged`), panics or silent hot-commits after an exited DNS task during unlocked preparation, saved revision corruption on failed restarts, and `CommittedView::dns_ready` generation drift.

- **Sync commit**: `ca7369239de644917eaa0b00b9a5c9a5cb3723aa`
- **Model files**:
  - `formal/manage/ConfigTransaction.tla`
  - `formal/manage/ConfigTransaction.cfg` (compact 292-state model for chart output)
  - `formal/manage/ConfigTransaction_stress.cfg` (2,400-state expanded revision/generation/snapshot model)
  - `formal/manage/ConfigTransaction.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/manage/mod.rs`: `Shared::mutation`, `protected_mutation_permit`, `/api/config`, `/api/config/rollback`, `/api/certificates/reload`, `start_signal_reload`
- `src/manage/runtime.rs`: `Preparation::run`, `Manager::{preparation, commit, classify_config_with_running, resolver, stop, restore, finish_restore, reap_exited, retry_startup, reload_certificates, recover_certificates, check_reload_target, publish_observation}`
- `src/manage/observation.rs`: `CommittedView::{dns_ready, resolver}`, `Observation::{publish, snapshot, running_resolver}`
- `src/manage/dns_retry.rs`: `run` (`reap_exited` under mutex without permit, `try_acquire_owned` + `retry_startup` with permit)
- `src/config.rs`: `Config::classify_change`, `ChangeImpact`

If git shows changes in those files since `ca7369239de644917eaa0b00b9a5c9a5cb3723aa` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Mutation permit mutual exclusion (`InvPermitExclusion`).** At most one top-level configuration or certificate lifecycle mutation holds the `mutation` permit at a time. Breaking this lets overlapping API calls or SIGHUP certificate reloads interleave across unlocked async steps and corrupt runtime state.
2. **Optimistic revision and snapshot gate (`InvOptimisticRevisionGate`).** A prepared `PreparedCandidate` cannot commit after `saved.revision` advances (`RevisionChanged`), and active runtime revision never exceeds saved authority. Breaking this overwrites newer administrator edits with stale payloads.
3. **Hot commits require an alive resolver (`InvHotRequiresAliveResolver`).** `Manager::commit` captures `self.resolver().cloned()` once before classifying `Hot` vs `Restart`; if the DNS task exited while `Manager` was unlocked during `Preparation::run`, hot commits automatically upgrade to a full restart. Breaking this panics in `PUT /api/config` or silently reports a hot reload against dead DNS.
4. **Failed restart commits preserve saved configuration (`InvRestartFailurePreservesSaved`).** When `Server::bind_with_policy` fails during a restart commit, `Manager::commit` runs `restore(&previous)` and never saves the rejected candidate revision. Breaking this leaves an unbootable configuration persisted on disk.
5. **Stable phase agrees with health readiness (`InvStablePhaseConsistency`).** Whenever `phase == Phase::Stable` and DNS is missing or exited, health readiness is cleared (`~healthReady`). Breaking this lets management APIs report stopped/dead DNS as healthy.
6. **Observation `dns_ready` generation bound (`InvDnsReadyGenerationBound`).** Lock-free `CommittedView::dns_ready` holds only when DNS is running, alive, and matches `Manager::generation`. Breaking this misleads callers and status dashboards during generation handovers.

## Scope, bounds, and assumptions

- **Checked**: `Shared::mutation` permit serialization, `Manager` mutex release during `Preparation::run` and `reload_certificates`, unlocked `DnsTaskExit` and lock-without-permit `reap_exited()`, single-capture `Hot` -> `Restart` upgrade, failed restart bind falling back to `restore(&previous)` without bumping `savedRev`, and lock-free `CommittedView` generation matching.
- **Bounds**: compact config sets `MAX_REV = 3, MAX_GEN = 2, MAX_SNAP = 2` (292 states); stress config sets `MAX_REV = 3, MAX_GEN = 4, MAX_SNAP = 3` (2,400 states).
- **Abstracted or left to Rust tests**: TLS certificate PEM parsing and HTTP downgrade checks (`src/manage/transport.rs`), Turnstile challenge verification (`src/manage/turnstile.rs`), and SQLite persistence (`src/manage/store.rs`) are verified by Rust tests in `src/manage/runtime_tests.rs` and `tests/manage.rs`.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/manage/ConfigTransaction.tla` using `formal/manage/ConfigTransaction.cfg` and view module `formal/manage/ConfigTransaction.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/manage/ConfigTransaction.tla` using `formal/manage/ConfigTransaction_stress.cfg` to verify expanded revision, generation, and snapshot bounds.

Also run the Rust management runtime tests when verifying code edits:

```sh
cargo test --locked --lib manage::runtime::tests
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against `src/manage/mod.rs`, `src/manage/runtime.rs`, `src/manage/observation.rs`, and `src/manage/dns_retry.rs`:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the user harm in plain words before modifying product code.
   - **Modeling error or drift**: a step cannot occur in the current Rust code (for example, locking order or `Manager::commit` error handling changed). Follow `/maintain-formal-verification-skill` to update `formal/manage/ConfigTransaction.tla`, prove the updated model catches a matching scratch break, then advance the sync commit above.
