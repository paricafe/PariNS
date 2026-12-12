---
name: formal-verify-upstreams
description: "Formally verify PariNS upstream transport fallback gated on NotSent, non-replay of sent requests, HTTP/3 cooldown backoff bounds, Arc::ptr_eq successor isolation, and connection-pool slot/semaphore conservation. Use when modifying src/upstreams/h3.rs, src/upstreams/transport.rs, src/upstreams.rs, src/tls.rs, src/tls/pool.rs, or src/doh.rs."
---

# Formal verification for upstream transport backoff, fallback, and pool slots

This skill guards the PariNS upstream transport pool against falling back or switching targets after a request has left the wire, replaying sent non-idempotent traffic, drifting outside the 2s..30s HTTP/3 cooldown curve, letting retired HTTP/3 connections overwrite successor cooldown state, and leaking connection slots or semaphore permits.

- **Sync commit**: `5dc98a95c21e5ce3bff89b2a551b0d7210b774ae`
- **Model files**:
  - `formal/upstreams/UpstreamTransport.tla`
  - `formal/upstreams/UpstreamTransport.cfg` (compact 108-state model for chart output)
  - `formal/upstreams/UpstreamTransport_stress.cfg` (520,923-state concurrent, multi-round backoff model)
  - `formal/upstreams/UpstreamTransport.view.mjs`

## When this skill applies

Run this verification before finishing any change that touches these covered files or symbols:

- `src/upstreams/h3.rs`: `Client::{exchange, connection, finish_request}`, `State::{connection_failed, answered, finish}`, `definite_refusal`, `COOLDOWN_FIRST`, `COOLDOWN_MAX`
- `src/upstreams/transport.rs`: `Client::{exchange, https, h2_request, h2_retire, quic, quic_retire}`, `InFlight`, `Usage`, `doh_head`, `doh_chunk`, `doh_answer`
- `src/upstreams.rs`: `NotSent`, `not_sent`, `Pool::{exchange_observed, exchange_inner}`
- `src/tls.rs`: `Upstream::exchange_inner`, `ClosedBeforeResponse`
- `src/tls/pool.rs`: `Pool::checkout`, `Lease::drop`
- `src/doh.rs`: `serve`, `connection`

If git shows changes in those files since `5dc98a95c21e5ce3bff89b2a551b0d7210b774ae` that were not yet verified, invoke `/maintain-formal-verification-skill` first.

## Verified properties and user harm

1. **Fallback and failover require `NotSent` (`InvFallbackOnlyOnNotSent`).** HTTP/3 only falls back to HTTP/2 and hostname pools only advance to the next bootstrap address when the failed attempt returns `NotSent` before writing the query. Breaking this turns partial upstream failures into multi-protocol or multi-server amplification.
2. **Sent requests are never replayed (`InvNoReplayAfterSent`).** Once request bytes or HTTP `HEADERS` are written to a transport connection (`sent = true`), that attempt never retries on a fallback protocol or another bootstrap target (`reqWireSends <= 1`). Breaking this replays non-idempotent traffic after an upstream already received the query.
3. **HTTP/3 cooldown is bounded and monotonic (`InvCooldownBoundedMonotonic`).** Consecutive connection failures double the backoff from 2s to a strict 30s ceiling (`2, 4, 8, 16, 30`), never double-bump during an active cooldown window, and reset to zero only on a verified HTTP/3 answer. Breaking this pins endpoints out indefinitely or hammers broken QUIC peers without backoff.
4. **Retired connections cannot mutate successor cooldown (`InvStaleConnCannotMutateSuccessor`).** `State::finish` verifies `Arc::ptr_eq` against the current active connection before mutating `retry_after` or `failures`. Breaking this lets a late completion or error from a retired connection clear or corrupt a newer connection's cooldown state.
5. **Connection slots and semaphore permits stay conserved (`InvSlotAndPermitConservation`).** HTTP/3 in-flight `Usage` counts match active requests, and pooled HTTP/2 / DoT slot busy flags are cleared in `Lease::drop` before returning the semaphore permit. Breaking this leaks pool capacity until requests deadlock waiting for an available slot.

## Scope, bounds, and assumptions

- **Checked**: pre-send `NotSent` gating across HTTP/3, HTTP/2, and multi-address bootstrap rotation; single-send enforcement per request; exponential 2s..30s cooldown progression, expiry, and reset; `definite_refusal` sticky disablement; `Arc::ptr_eq` identity check in `State::finish`; and two-step `slotBusy` / `slotPermits` release ordering.
- **Bounds**: compact model sets `Reqs = {1}, MAX_ADDRS = 2, MAX_H3_CONNS = 2, MAX_FAILURES = 5, MAX_SLOTS = 1, MAX_ROUNDS = 0` (108 states); stress model sets `Reqs = {1, 2}, MAX_ADDRS = 2, MAX_H3_CONNS = 3, MAX_FAILURES = 5, MAX_SLOTS = 2, MAX_ROUNDS = 4` (520,923 states).
- **Abstracted or left to Rust tests**: HTTP `Age` TTL subtraction (`doh_head`, `apply_http_age`), DoT's documented single reconnect on `ClosedBeforeResponse` before the first response byte arrives (`src/tls.rs`), and `Mode::Parallel` racing cancellation (`src/upstreams.rs`) are verified by unit and integration tests in `src/upstreams/h3.rs`, `src/upstreams/transport.rs`, `tests/upstreams.rs`, `tests/tls_pool.rs`, and `tests/quic.rs`.

## How to run

Use `/statechart` on the TLA+ model:

1. Run `/statechart` against `formal/upstreams/UpstreamTransport.tla` using `formal/upstreams/UpstreamTransport.cfg` and view module `formal/upstreams/UpstreamTransport.view.mjs` (writes output outside the repo so the checkout stays clean).
2. Run `/statechart` against `formal/upstreams/UpstreamTransport.tla` using `formal/upstreams/UpstreamTransport_stress.cfg` to verify concurrent requests, full 2s..30s cooldown progression, sticky refusal, and two-step slot release ordering.

Also run the Rust upstream and TLS pool tests when verifying code edits:

```sh
cargo test --locked --lib upstreams::
cargo test --locked --lib tls::pool::
cargo test --locked --test upstreams --test tls_pool --test quic
```

## Interpreting failures

1. **Do not weaken invariants or edit production code silently.**
2. Replay the shortest counterexample printed by `/statechart` step-by-step against `src/upstreams/h3.rs`, `src/upstreams/transport.rs`, `src/upstreams.rs`, `src/tls.rs`, and `src/tls/pool.rs`:
   - **Real bug**: every step in the counterexample is reachable in the Rust code. Report the counterexample path and the user harm in plain words before modifying product code.
   - **Modeling error or drift**: a step cannot occur in the current Rust code (for example, `NotSent` wrapping or `State::finish` guards changed). Follow `/maintain-formal-verification-skill` to update `formal/upstreams/UpstreamTransport.tla`, prove the updated model catches a matching scratch break, then advance the sync commit above.
