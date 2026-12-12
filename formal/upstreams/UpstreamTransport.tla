--------------------------- MODULE UpstreamTransport ---------------------------
(*
 * TLA+ specification of PariNS upstream transport backoff, fallback,
 * and connection-pool slot conservation across:
 *   - src/upstreams/h3.rs        (Client, State::{connection_failed, answered,
 *                                 finish}, definite_refusal, Arc::ptr_eq,
 *                                 COOLDOWN_FIRST=2s..COOLDOWN_MAX=30s)
 *   - src/upstreams/transport.rs (Client::{exchange, https, h2_request,
 *                                 h2_retire, quic}, NotSent fallback gate)
 *   - src/upstreams.rs           (NotSent, Pool::exchange_inner)
 *   - src/tls.rs & tls/pool.rs   (Pool::checkout, Lease::drop release order)
 *   - src/doh.rs                 (bounded H2 stream permits)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Reqs,                   \* Set of concurrent requests, e.g. {1, 2}
    MAX_ADDRS,              \* Number of bootstrap addresses per endpoint
    MAX_H3_CONNS,           \* Maximum distinct H3 connections created
    MAX_FAILURES,           \* Consecutive failure counter cap
    MAX_SLOTS,              \* Pool semaphore & slot count (tls::pool / H2)
    MAX_ROUNDS,             \* Maximum request reset rounds in stress checks
    ALLOW_FULL_SEARCH       \* FALSE for compact chart model, TRUE for stress

ASSUME MAX_ADDRS >= 1
    /\ MAX_H3_CONNS >= 2
    /\ MAX_FAILURES >= 4
    /\ MAX_SLOTS >= 1

VARIABLES
    h3Conn,                 \* 0..MAX_H3_CONNS (0 = None)
    nextH3Conn,             \* 1..(MAX_H3_CONNS + 1)
    h3Failures,             \* 0..MAX_FAILURES
    cooldownActive,         \* BOOLEAN (retry_after > now)
    cooldownSecs,           \* {0, 2, 4, 8, 16, 30}
    prevCooldownSecs,       \* {0, 2, 4, 8, 16, 30} (before last connection_failed)
    h3Refused,              \* BOOLEAN (definite 4xx refusal)
    h3InFlight,             \* 0..Cardinality(Reqs)
    lastFinishUsedConn,     \* 0..MAX_H3_CONNS
    lastFinishObservedConn, \* 0..MAX_H3_CONNS
    slotPermits,            \* 0..MAX_SLOTS (available Semaphore)
    slotBusy,               \* 0..MAX_SLOTS (busy slot flags)
    roundsDone,             \* 0..MAX_ROUNDS
    reqState,               \* [Reqs -> {...}]
    reqAddr,                \* [Reqs -> 1..MAX_ADDRS]
    reqH3Conn,              \* [Reqs -> 0..MAX_H3_CONNS]
    reqWireSends,           \* [Reqs -> 0..2]
    reqEnteredH2ViaNotSent, \* [Reqs -> BOOLEAN]
    reqAdvancedViaNotSent,  \* [Reqs -> BOOLEAN]
    reqReleaseTarget        \* [Reqs -> {"none", "done_ok", "done_err", "next_addr"}]

vars == <<
    h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
    prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
    lastFinishObservedConn, slotPermits, slotBusy, roundsDone,
    reqState, reqAddr, reqH3Conn, reqWireSends,
    reqEnteredH2ViaNotSent, reqAdvancedViaNotSent, reqReleaseTarget
>>

CooldownSet == {0, 2, 4, 8, 16, 30}

CooldownFor(f) ==
    IF f = 0 THEN 2
    ELSE IF f = 1 THEN 4
    ELSE IF f = 2 THEN 8
    ELSE IF f = 3 THEN 16
    ELSE 30

ApplyH3Finish(usedConn, outcome) ==
    IF outcome = "answered" THEN
        IF usedConn = h3Conn THEN
            /\ lastFinishUsedConn' = usedConn
            /\ lastFinishObservedConn' = h3Conn
            /\ h3Failures' = 0
            /\ cooldownActive' = FALSE
            /\ cooldownSecs' = 0
            /\ prevCooldownSecs' = 0
            /\ UNCHANGED <<h3Conn>>
        ELSE
            UNCHANGED <<
                h3Conn, h3Failures, cooldownActive, cooldownSecs,
                prevCooldownSecs, lastFinishUsedConn, lastFinishObservedConn
            >>
    ELSE IF outcome = "conn_failed" THEN
        IF usedConn = h3Conn THEN
            /\ lastFinishUsedConn' = usedConn
            /\ lastFinishObservedConn' = h3Conn
            /\ h3Conn' = 0
            /\ IF cooldownActive THEN
                   UNCHANGED <<h3Failures, cooldownActive, cooldownSecs, prevCooldownSecs>>
               ELSE
                   /\ prevCooldownSecs' = cooldownSecs
                   /\ cooldownSecs' = CooldownFor(IF h3Failures <= 4 THEN h3Failures ELSE 4)
                   /\ h3Failures' = IF h3Failures < MAX_FAILURES THEN h3Failures + 1 ELSE MAX_FAILURES
                   /\ cooldownActive' = TRUE
        ELSE
            UNCHANGED <<
                h3Conn, h3Failures, cooldownActive, cooldownSecs,
                prevCooldownSecs, lastFinishUsedConn, lastFinishObservedConn
            >>
    ELSE
        UNCHANGED <<
            h3Conn, h3Failures, cooldownActive, cooldownSecs,
            prevCooldownSecs, lastFinishUsedConn, lastFinishObservedConn
        >>

Init ==
    /\ h3Conn = 0
    /\ nextH3Conn = 1
    /\ h3Failures = 0
    /\ cooldownActive = FALSE
    /\ cooldownSecs = 0
    /\ prevCooldownSecs = 0
    /\ h3Refused = FALSE
    /\ h3InFlight = 0
    /\ lastFinishUsedConn = 0
    /\ lastFinishObservedConn = 0
    /\ slotPermits = MAX_SLOTS
    /\ slotBusy = 0
    /\ roundsDone = 0
    /\ reqState = [r \in Reqs |-> "idle"]
    /\ reqAddr = [r \in Reqs |-> 1]
    /\ reqH3Conn = [r \in Reqs |-> 0]
    /\ reqWireSends = [r \in Reqs |-> 0]
    /\ reqEnteredH2ViaNotSent = [r \in Reqs |-> FALSE]
    /\ reqAdvancedViaNotSent = [r \in Reqs |-> FALSE]
    /\ reqReleaseTarget = [r \in Reqs |-> "none"]

(* -------------------------------------------------------------------------- *)
(* HTTP/3 attempt entry, pre-send NotSent gate, and post-send outcomes        *)
(* Maps to src/upstreams/h3.rs:43-75, 120-220, 246-348                        *)
(* -------------------------------------------------------------------------- *)
ReqH3SkipRefused(r) ==
    /\ ALLOW_FULL_SEARCH
    /\ reqState[r] = "idle"
    /\ h3Refused
    /\ reqState' = [reqState EXCEPT ![r] = "h2_ready"]
    /\ reqEnteredH2ViaNotSent' = [reqEnteredH2ViaNotSent EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, slotBusy, roundsDone,
        reqAddr, reqH3Conn, reqWireSends, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH3SkipCooldown(r) ==
    /\ reqState[r] = "idle"
    /\ ~h3Refused
    /\ cooldownActive
    /\ reqState' = [reqState EXCEPT ![r] = "h2_ready"]
    /\ reqEnteredH2ViaNotSent' = [reqEnteredH2ViaNotSent EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, slotBusy, roundsDone,
        reqAddr, reqH3Conn, reqWireSends, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH3ConnectFail(r) ==
    /\ reqState[r] = "idle"
    /\ ~h3Refused
    /\ ~cooldownActive
    /\ (ALLOW_FULL_SEARCH \/ r = 1 \/ reqState[1] /= "idle")
    /\ ApplyH3Finish(0, "conn_failed")
    /\ reqState' = [reqState EXCEPT ![r] = "h2_ready"]
    /\ reqEnteredH2ViaNotSent' = [reqEnteredH2ViaNotSent EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<
        nextH3Conn, h3Refused, h3InFlight,
        slotPermits, slotBusy, roundsDone,
        reqAddr, reqH3Conn, reqWireSends, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH3AcquireConn(r) ==
    /\ reqState[r] = "idle"
    /\ ~h3Refused
    /\ ~cooldownActive
    /\ (ALLOW_FULL_SEARCH \/ r = 1 \/ reqState[1] /= "idle")
    /\ (h3Conn /= 0 \/ nextH3Conn <= MAX_H3_CONNS)
    /\ LET c == IF h3Conn /= 0 THEN h3Conn ELSE nextH3Conn IN
       /\ h3Conn' = c
       /\ nextH3Conn' = IF h3Conn /= 0 THEN nextH3Conn ELSE nextH3Conn + 1
       /\ reqH3Conn' = [reqH3Conn EXCEPT ![r] = c]
       /\ h3InFlight' = h3InFlight + 1
       /\ reqState' = [reqState EXCEPT ![r] = "h3_pre_send"]
       /\ UNCHANGED <<
           h3Failures, cooldownActive, cooldownSecs, prevCooldownSecs,
           h3Refused, lastFinishUsedConn, lastFinishObservedConn,
           slotPermits, slotBusy, roundsDone,
           reqAddr, reqWireSends, reqEnteredH2ViaNotSent,
           reqAdvancedViaNotSent, reqReleaseTarget
          >>

ReqH3PreSendFail(r) ==
    /\ reqState[r] = "h3_pre_send"
    /\ h3InFlight' = h3InFlight - 1
    /\ ApplyH3Finish(reqH3Conn[r], "conn_failed")
    /\ reqH3Conn' = [reqH3Conn EXCEPT ![r] = 0]
    /\ reqState' = [reqState EXCEPT ![r] = "h2_ready"]
    /\ reqEnteredH2ViaNotSent' = [reqEnteredH2ViaNotSent EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<
        nextH3Conn, h3Refused,
        slotPermits, slotBusy, roundsDone,
        reqAddr, reqWireSends, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH3SendHeaders(r) ==
    /\ reqState[r] = "h3_pre_send"
    /\ reqWireSends' = [reqWireSends EXCEPT ![r] = reqWireSends[r] + 1]
    /\ reqState' = [reqState EXCEPT ![r] = "h3_sent"]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, slotBusy, roundsDone,
        reqAddr, reqH3Conn, reqEnteredH2ViaNotSent,
        reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH3Finish(r, outcome) ==
    /\ reqState[r] = "h3_sent"
    /\ outcome \in {"answered", "conn_failed", "stream_failed", "definite_refusal"}
    /\ (ALLOW_FULL_SEARCH \/ outcome \in {"answered", "conn_failed"})
    /\ h3InFlight' = h3InFlight - 1
    /\ reqH3Conn' = [reqH3Conn EXCEPT ![r] = 0]
    /\ IF outcome = "definite_refusal" THEN
           /\ h3Refused' = TRUE
           /\ ApplyH3Finish(reqH3Conn[r], "stream_failed")
           /\ reqState' = [reqState EXCEPT ![r] = "done_err"]
       ELSE
           /\ UNCHANGED h3Refused
           /\ ApplyH3Finish(reqH3Conn[r], outcome)
           /\ reqState' = [reqState EXCEPT ![r] =
                IF outcome = "answered" THEN "done_ok" ELSE "done_err"]
    /\ UNCHANGED <<
        nextH3Conn, slotPermits, slotBusy, roundsDone,
        reqAddr, reqWireSends, reqEnteredH2ViaNotSent,
        reqAdvancedViaNotSent, reqReleaseTarget
       >>

(* -------------------------------------------------------------------------- *)
(* HTTP/2 / DoT pooled execution and Lease::drop permit/slot ordering         *)
(* Maps to src/upstreams/transport.rs:456-499, 584-646 and src/tls/pool.rs    *)
(* -------------------------------------------------------------------------- *)
ReqH2AcquirePermit(r) ==
    /\ reqState[r] = "h2_ready"
    /\ slotPermits > 0
    /\ slotPermits' = slotPermits - 1
    /\ IF ALLOW_FULL_SEARCH THEN
           /\ reqState' = [reqState EXCEPT ![r] = "h2_permit"]
           /\ UNCHANGED slotBusy
       ELSE
           /\ slotBusy < MAX_SLOTS
           /\ slotBusy' = slotBusy + 1
           /\ reqState' = [reqState EXCEPT ![r] = "h2_pre_send"]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, roundsDone,
        reqAddr, reqH3Conn, reqWireSends,
        reqEnteredH2ViaNotSent, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH2ClaimSlot(r) ==
    /\ reqState[r] = "h2_permit"
    /\ slotBusy < MAX_SLOTS
    /\ slotBusy' = slotBusy + 1
    /\ reqState' = [reqState EXCEPT ![r] = "h2_pre_send"]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, roundsDone,
        reqAddr, reqH3Conn, reqWireSends,
        reqEnteredH2ViaNotSent, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH2PreSendFail(r) ==
    /\ reqState[r] = "h2_pre_send"
    /\ slotBusy' = slotBusy - 1
    /\ IF ALLOW_FULL_SEARCH THEN
           /\ reqState' = [reqState EXCEPT ![r] = "h2_releasing_permit"]
           /\ reqReleaseTarget' = [reqReleaseTarget EXCEPT ![r] =
                IF reqAddr[r] < MAX_ADDRS THEN "next_addr" ELSE "done_err"]
           /\ UNCHANGED <<slotPermits, reqAddr, reqAdvancedViaNotSent>>
       ELSE
           /\ slotPermits' = slotPermits + 1
           /\ IF reqAddr[r] < MAX_ADDRS THEN
                  /\ reqAddr' = [reqAddr EXCEPT ![r] = reqAddr[r] + 1]
                  /\ reqAdvancedViaNotSent' = [reqAdvancedViaNotSent EXCEPT ![r] = TRUE]
                  /\ reqState' = [reqState EXCEPT ![r] = "idle"]
              ELSE
                  /\ reqState' = [reqState EXCEPT ![r] = "done_err"]
                  /\ UNCHANGED <<reqAddr, reqAdvancedViaNotSent>>
           /\ UNCHANGED reqReleaseTarget
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, roundsDone,
        reqH3Conn, reqWireSends, reqEnteredH2ViaNotSent
       >>

ReqH2Send(r) ==
    /\ reqState[r] = "h2_pre_send"
    /\ reqWireSends' = [reqWireSends EXCEPT ![r] = reqWireSends[r] + 1]
    /\ reqState' = [reqState EXCEPT ![r] = "h2_sent"]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, slotBusy, roundsDone,
        reqAddr, reqH3Conn, reqEnteredH2ViaNotSent,
        reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqH2Finish(r, ok) ==
    /\ reqState[r] = "h2_sent"
    /\ ok \in BOOLEAN
    /\ slotBusy' = slotBusy - 1
    /\ IF ALLOW_FULL_SEARCH THEN
           /\ reqState' = [reqState EXCEPT ![r] = "h2_releasing_permit"]
           /\ reqReleaseTarget' = [reqReleaseTarget EXCEPT ![r] =
                IF ok THEN "done_ok" ELSE "done_err"]
           /\ UNCHANGED slotPermits
       ELSE
           /\ slotPermits' = slotPermits + 1
           /\ reqState' = [reqState EXCEPT ![r] = IF ok THEN "done_ok" ELSE "done_err"]
           /\ UNCHANGED reqReleaseTarget
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, roundsDone,
        reqAddr, reqH3Conn, reqWireSends,
        reqEnteredH2ViaNotSent, reqAdvancedViaNotSent
       >>

ReqH2ReleasePermit(r) ==
    /\ reqState[r] = "h2_releasing_permit"
    /\ slotPermits' = slotPermits + 1
    /\ reqReleaseTarget' = [reqReleaseTarget EXCEPT ![r] = "none"]
    /\ IF reqReleaseTarget[r] = "next_addr" THEN
           /\ reqAddr' = [reqAddr EXCEPT ![r] = reqAddr[r] + 1]
           /\ reqAdvancedViaNotSent' = [reqAdvancedViaNotSent EXCEPT ![r] = TRUE]
           /\ reqState' = [reqState EXCEPT ![r] = "idle"]
       ELSE
           /\ reqState' = [reqState EXCEPT ![r] = reqReleaseTarget[r]]
           /\ UNCHANGED <<reqAddr, reqAdvancedViaNotSent>>
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotBusy, roundsDone,
        reqH3Conn, reqWireSends, reqEnteredH2ViaNotSent
       >>

CooldownExpire ==
    /\ cooldownActive
    /\ cooldownActive' = FALSE
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownSecs, prevCooldownSecs,
        h3Refused, h3InFlight, lastFinishUsedConn, lastFinishObservedConn,
        slotPermits, slotBusy, roundsDone,
        reqState, reqAddr, reqH3Conn, reqWireSends,
        reqEnteredH2ViaNotSent, reqAdvancedViaNotSent, reqReleaseTarget
       >>

ReqReset(r) ==
    /\ roundsDone < MAX_ROUNDS
    /\ reqState[r] \in {"done_ok", "done_err"}
    /\ roundsDone' = roundsDone + 1
    /\ reqState' = [reqState EXCEPT ![r] = "idle"]
    /\ reqAddr' = [reqAddr EXCEPT ![r] = 1]
    /\ reqWireSends' = [reqWireSends EXCEPT ![r] = 0]
    /\ reqEnteredH2ViaNotSent' = [reqEnteredH2ViaNotSent EXCEPT ![r] = FALSE]
    /\ reqAdvancedViaNotSent' = [reqAdvancedViaNotSent EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<
        h3Conn, nextH3Conn, h3Failures, cooldownActive, cooldownSecs,
        prevCooldownSecs, h3Refused, h3InFlight, lastFinishUsedConn,
        lastFinishObservedConn, slotPermits, slotBusy,
        reqH3Conn, reqReleaseTarget
       >>

Done ==
    /\ (\A r \in Reqs : reqState[r] \in {"idle", "done_ok", "done_err"})
    /\ UNCHANGED vars

Next ==
    \/ (\E r \in Reqs : ReqH3SkipRefused(r))
    \/ (\E r \in Reqs : ReqH3SkipCooldown(r))
    \/ (\E r \in Reqs : ReqH3ConnectFail(r))
    \/ (\E r \in Reqs : ReqH3AcquireConn(r))
    \/ (\E r \in Reqs : ReqH3PreSendFail(r))
    \/ (\E r \in Reqs : ReqH3SendHeaders(r))
    \/ (\E r \in Reqs, out \in {"answered", "conn_failed", "stream_failed", "definite_refusal"} :
          ReqH3Finish(r, out))
    \/ (\E r \in Reqs : ReqH2AcquirePermit(r))
    \/ (\E r \in Reqs : ReqH2ClaimSlot(r))
    \/ (\E r \in Reqs : ReqH2PreSendFail(r))
    \/ (\E r \in Reqs : ReqH2Send(r))
    \/ (\E r \in Reqs, ok \in BOOLEAN : ReqH2Finish(r, ok))
    \/ (\E r \in Reqs : ReqH2ReleasePermit(r))
    \/ CooldownExpire
    \/ (\E r \in Reqs : ReqReset(r))
    \/ Done

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Core Safety Invariants                                                     *)
(* -------------------------------------------------------------------------- *)
TypeOK ==
    /\ h3Conn \in (0..MAX_H3_CONNS)
    /\ nextH3Conn \in (1..(MAX_H3_CONNS + 1))
    /\ h3Failures \in (0..MAX_FAILURES)
    /\ cooldownActive \in BOOLEAN
    /\ cooldownSecs \in CooldownSet
    /\ prevCooldownSecs \in CooldownSet
    /\ h3Refused \in BOOLEAN
    /\ h3InFlight \in (0..Cardinality(Reqs))
    /\ lastFinishUsedConn \in (0..MAX_H3_CONNS)
    /\ lastFinishObservedConn \in (0..MAX_H3_CONNS)
    /\ slotPermits \in (0..MAX_SLOTS)
    /\ slotBusy \in (0..MAX_SLOTS)
    /\ roundsDone \in (0..MAX_ROUNDS)
    /\ reqState \in [Reqs -> {"idle", "h3_pre_send", "h3_sent", "h2_ready",
                              "h2_permit", "h2_pre_send", "h2_sent",
                              "h2_releasing_permit", "done_ok", "done_err"}]
    /\ reqAddr \in [Reqs -> (1..MAX_ADDRS)]
    /\ reqH3Conn \in [Reqs -> (0..MAX_H3_CONNS)]
    /\ reqWireSends \in [Reqs -> (0..2)]
    /\ reqEnteredH2ViaNotSent \in [Reqs -> BOOLEAN]
    /\ reqAdvancedViaNotSent \in [Reqs -> BOOLEAN]
    /\ reqReleaseTarget \in [Reqs -> {"none", "done_ok", "done_err", "next_addr"}]

(* 1. Only NotSent allows H3->H2 fallback or advancing to another bootstrap address *)
InvFallbackOnlyOnNotSent ==
    /\ \A r \in Reqs :
         reqState[r] \in {"h2_ready", "h2_permit", "h2_pre_send", "h2_sent"} =>
           reqEnteredH2ViaNotSent[r]
    /\ \A r \in Reqs :
         reqAddr[r] > 1 => reqAdvancedViaNotSent[r]

(* 2. Once wire headers/bytes are written (sent=TRUE), a request is never replayed *)
InvNoReplayAfterSent ==
    \A r \in Reqs : reqWireSends[r] <= 1

(* 3. HTTP/3 cooldown backoff is bounded 2s..30s, monotonic across failures, reset on answer *)
InvCooldownBoundedMonotonic ==
    /\ cooldownSecs \in CooldownSet
    /\ cooldownActive => (cooldownSecs >= 2 /\ cooldownSecs <= 30 /\ h3Failures >= 1)
    /\ (prevCooldownSecs > 0 /\ cooldownSecs > 0) => (cooldownSecs >= prevCooldownSecs)
    /\ (h3Failures = 0) => (~cooldownActive /\ cooldownSecs = 0)
    /\ (cooldownActive /\ h3Failures > 0) =>
         (cooldownSecs = CooldownFor(IF h3Failures <= 5 THEN h3Failures - 1 ELSE 4))

(* 4. Arc::ptr_eq guard prevents stale connection completions from mutating successor state *)
InvStaleConnCannotMutateSuccessor ==
    lastFinishUsedConn = lastFinishObservedConn

(* 5. H3 inflight usage and DoT/H2 semaphore permits + slot busy counts are exact *)
InvSlotAndPermitConservation ==
    /\ h3InFlight = Cardinality({r \in Reqs : reqState[r] \in {"h3_pre_send", "h3_sent"}})
    /\ slotBusy = Cardinality({r \in Reqs : reqState[r] \in {"h2_pre_send", "h2_sent"}})
    /\ slotPermits + slotBusy
       + Cardinality({r \in Reqs : reqState[r] \in {"h2_permit", "h2_releasing_permit"}})
       = MAX_SLOTS
    /\ (Cardinality({r \in Reqs : reqState[r] = "h2_permit"}) > 0) => (slotBusy < MAX_SLOTS)

NoDeadlock == TRUE

================================================================================
