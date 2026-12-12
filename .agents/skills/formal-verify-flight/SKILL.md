---
name: formal-verify-flight
description: "Formally verify PariNS bounded in-flight coalescing, Hold::leave last-waiter cancellation handover, bounded Refresh scheduling, Refresh::shutdown draining convergence, and single-deadline or generation/epoch isolation. Use when modifying src/flight.rs, src/resolver.rs, or src/resolver/refresh.rs."
---

# Formal verification for in-flight coalescing, cancellation handover, and bounded refresh

This skill guards the PariNS request coalescing registry and background refresh scheduler against duplicate active upstream fills for the same key, foreground cancellation poisoning shared waiters or dropping sent fills without refresh handover, `Hold` or `Refresh` capacity leaks, premature `Refresh::shutdown` completion before active `Completion` drops drain, and late-joiner deadline or epoch/generation drift.

- **Sync commit**: `5dc98a95c21e5ce3bff89b2a551b0d7210b774ae`
- **Model files**:
  - `formal/flight/FlightRefresh.tla`
  - `formal/flight/FlightRefresh.cfg` (compact 157-state model for chart output)
  - `formal/flight/FlightRefresh_stress.cfg` (264,594-state multi-generation, epoch/clock model)
  - `formal/flight/FlightRefresh.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/flight.rs`: `Hold::{new, leave, drop}`, `Flights::join`, `Role`
- `src/resolver.rs`: `Generation::flights`, `Resolver::{replace_cache, shutdown_refresh, resolve_inner}`, `Waiting::{result, drop}`, `Exchange::run`
- `src/resolver/refresh.rs`: `Refresh::{schedule, cancel, shutdown}`, `Completion::drop`, `Purpose`

If git shows changes in those files since `5dc98a95c21e5ce3bff89b2a551b0d7210b774ae` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Unique active fill per shared key (`InvUniqueActiveFillPerKey`).** At most one active shared `Flights` entry and at most one active `Refresh` slot exist for any `(generation, epoch)` key. Breaking this amplifies duplicate upstream queries or collides background refresh completions.
2. **Cancellation safety and last-waiter fill handover (`InvCancelSafetyAndLastWaiterHandover`).** Cancelling a non-last waiter never poisons or cancels a shared flight (`fHolds > 1`), at most one caller enters the last-waiter path per flight, and `Purpose::Fill` handovers carry `sent = true`. Breaking this drops responses for remaining callers or wastes refresh slots on unsent queries.
3. **Hold and Refresh capacity conservation (`InvHoldAndRefreshCapacityExact`).** Every flight's `holds` equals its active foreground callers plus any refresh handover, bounded by `max_waiters`; `Refresh` active and start counts never exceed `max_inflight` and `rate_per_sec` across closed, panicked, or aborted futures, and active keys stay disjoint from cooldown keys. Breaking this leaks slots until future misses or fills are permanently rejected.
4. **Refresh shutdown convergence (`InvShutdownConvergence`).** `Refresh::shutdown` finishes only after `closed` is set, spawned tasks are aborted, and `active` reaches zero (including any concurrent `schedule()` task whose `work()` factory ran outside the mutex before `Lock 2`). Breaking this lets a generation retire or snapshot cache before background fill futures finish dropping.
5. **Single deadline and generation/epoch isolation (`InvDeadlineAndGenerationIsolation`).** Late joiners inherit the leader's original deadline tick (`fDeadline = fBornTick`), callers only join flights matching their pinned `(generation, epoch)` (`epoch < current.0` gets an isolated unshared group), and retired generations keep `Refresh` closed. Breaking this extends upstream timeouts across joiners or leaks stale-epoch responses into newer caches.

## Scope, bounds, and assumptions

- **Checked**: `Flights::join` deduplication and stale-epoch isolation (`epoch < current.0`), `Hold::leave` atomic last-waiter CAS semantics, `Waiting::drop` sent-fill handover to `Refresh::schedule`, `Refresh::schedule` two-lock window (`Lock 1` active insert -> unlocked `work()` factory / unwind -> `Lock 2` closed recheck), `Refresh::shutdown` `drained` await loop, `Resolver::replace_cache` cancelling retired refreshers, and single-deadline preservation.
- **Bounds**: compact model sets `Callers = {1, 2}, MAX_FLIGHTS = 2, MAX_WAITERS = 2, MAX_EPOCH = 1, MAX_GEN = 1, MAX_REFRESH_INFLIGHT = 1, MAX_RATE = 1, MAX_TICK = 1` (157 states); stress model expands `MAX_GEN = 2, ALLOW_CLOCK_EPOCH = TRUE, ALLOW_FULL_SEARCH = TRUE` (264,594 states). An extended single-generation verification with `ALLOW_PREFETCH = TRUE, ALLOW_DELAYED_PIN = TRUE, MAX_RATE = 2` (489,024 states) also covers prefetch sharing, delayed-pin rejection at `MAX_FLIGHTS`, and panic unwinds.
- **Abstracted or left to Rust tests**: canonical query-key serialization (`protocol::canonical_work_key`), exact Rust atomic memory orderings (`Ordering::AcqRel` vs `Acquire`), 1-second `starts` sliding window math, and ECS / stale fallback per-caller decisions are verified by unit and integration tests in `src/flight.rs`, `src/resolver.rs`, `src/resolver/refresh.rs`, `tests/coalescing.rs`, `tests/cancelled_fill.rs`, and `tests/cache_refresh.rs`.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/flight/FlightRefresh.tla` using `formal/flight/FlightRefresh.cfg` and view module `formal/flight/FlightRefresh.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/flight/FlightRefresh.tla` using `formal/flight/FlightRefresh_stress.cfg` to verify multi-generation replacement, cache invalidation epoch isolation, and single-deadline preservation.

Also run the Rust flight and resolver tests when verifying code edits:

```sh
cargo test --locked --lib flight::
cargo test --locked --lib resolver::
cargo test --locked --test coalescing --test cancelled_fill --test cache_refresh
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against `src/flight.rs`, `src/resolver.rs`, and `src/resolver/refresh.rs`:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the user harm in plain words before modifying product code.
   - **Modeling error or drift**: a step cannot occur in the current Rust code (for example, `Hold::leave` or `Refresh::shutdown` lock guards changed). Follow `/maintain-formal-verification-skill` to update `formal/flight/FlightRefresh.tla`, prove the updated model catches a matching scratch break, then advance the sync commit above.
