---
name: formal-verify-updater
description: "Formally verify changes to the PariNS privileged updater protocol, root journal, crash recovery, and management update coordinator. Use when modifying src/update/, src/manage/updates*, or src/bin/parins-updater.rs."
---

# Formal verification for the privileged updater protocol

This skill guards the cross-process protocol between `parins --manage` and the root `parins-updater` helper against crash-interleaving, split-brain binary identity, premature unfreeze, and terminal-state resurrection bugs.

- **Sync commit**: `ca7369239de644917eaa0b00b9a5c9a5cb3723aa`
- **Model files**:
  - `formal/updater/UpdaterProtocol.tla`
  - `formal/updater/UpdaterProtocol.cfg` (compact 63-state model for chart output)
  - `formal/updater/UpdaterProtocol_stress.cfg` (extended interleaving and replay model)
  - `formal/updater/UpdaterProtocol.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/update/contract.rs`: `HELPER_PROTOCOL`, `Manifest::validate`, `Manifest::check_compatible`, `Manifest::matches_build`
- `src/update/ipc.rs`: `Request`, `Phase`, `PendingLaunch`, `PublicStatus::terminal_for`
- `src/update/executor/journal.rs`: `Operation`, `Journal::{load, status, finish, installation, supersede_manual_recovery, commit}`, `Readiness::observe`
- `src/update/executor/mod.rs`: `Executor::{register, install_restore, complete_installation, run, handle, abort, reject_stage, stage_gate, begin_stage, stage, commit, rollback, recover_journal}`, `terminal_fence`, `matching`
- `src/manage/updates.rs`: `Coordinator::{open, skip_restore, view}`
- `src/manage/updates/operation.rs`: `accept`, `abort_before_commit`, `run_loop`, `reconcile`, `heartbeat`, `stage_and_commit`
- `src/manage/updates/state.rs`: `AppState`, `validate`
- `src/bin/parins-updater.rs`

If git shows changes in those files since `ca7369239de644917eaa0b00b9a5c9a5cb3723aa` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Installed anchor matches live binary (`InvInstalledMatchesLiveWhenIdle`).** When no pending launch exists and the helper is not in `manual_required`, `journal.installed` equals the binary on disk. Breaking this causes future updates or rollbacks to validate against the wrong binary digest.
2. **No thaw with unresolved commit intent or binary mismatch (`InvNoThawWithUnresolvedCommitOrMismatch`).** The management coordinator never unfreezes mutations while `commit_intent` is set, a launch is pending, or the running binary differs from `journal.installed`. Breaking this lets configuration edits run during an active binary swap.
3. **Manual recovery gate holds (`InvManualRecoveryGate`).** Once an operation reaches `manual_required`, the coordinator stays frozen until a full non-restore reinstallation completes via `register` and `complete_installation`. Breaking this lets broken installations accept new updates or configuration writes.
4. **Terminal fences block resurrection (`InvTerminalFenceNoResurrection`).** Once `journal` records a terminal phase (`succeeded`, `rolled_back`, `failed`, `aborted`, or `manual_required`), replayed `Stage`, `Commit`, `Abort`, or `VerifyRecovery` requests cannot move it back to a non-terminal phase or overwrite an earlier terminal decision (except `manual_required` transitioning to `failed` via `supersede_manual_recovery`).
5. **Commit intent tracks active operation (`InvCommitIntentMatchesAppOperation`).** `commit_intent` persists only while the app coordinator tracks `committing` or post-restart `aborting`, and clears only after terminal reconciliation. Breaking this either orphans `update-state.json` validation or permanently locks out future updates.
6. **Rollback launch skips clean cache restore (`InvRollbackSkipsCacheRestore`).** Any rollback launch (`awaiting_readiness` or `skip_cache_restore`) withholds clean cache restoration so a failed newer release cannot poison the restored older version's cache.

## Scope, bounds, and assumptions

- **Checked**: single-operation lifecycle across two asynchronous processes (`parins --manage` and `parins-updater`), single-slot `update-request.json` inbox, `update-state.json` (`commit_intent`, `frozen`, `invocation_id`), `journal.json` (`operation`, `last_operation`, `pending_launch`, `installation_pending`), pre-commit abort, commit failure rollback, crash before or after `commit_intent`, mid-commit reboot recovery (`boot-recover` + `VerifyRecovery`), and full manual reinstall (`register` + `complete_installation`).
- **Abstracted or left to Rust tests**: intra-`flock` systemd calls (`systemctl stop/start`) are modeled as atomic transitions in `RootHandleCommit`; the 10-second `sample_seq` window in `Readiness::observe` and `/proc/<pid>/exe` digest checks are covered by unit tests in `src/update/executor/journal.rs` and `src/update/executor/mod.rs`, not by this TLA+ spec.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/updater/UpdaterProtocol.tla` using `formal/updater/UpdaterProtocol.cfg` and view module `formal/updater/UpdaterProtocol.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/updater/UpdaterProtocol.tla` using `formal/updater/UpdaterProtocol_stress.cfg` to check extended crash windows, `install-restore`, and terminal message replays.

Also run the Rust updater tests when verifying code edits:

```sh
cargo test --locked --lib update::
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against the Rust functions mapped above:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the violated promise in plain words before fixing product code.
   - **Modeling error or drift**: a step in the counterexample cannot occur in the current Rust code (for example, a newly added guard in `src/update/executor/mod.rs` blocks it). Follow `/maintain-formal-verification-skill` to update `formal/updater/UpdaterProtocol.tla` so each step mirrors the code, confirm an injected break in the new code makes the model fail, then advance the sync commit at the top of this file.
