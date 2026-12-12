----------------------------- MODULE FlightRefresh -----------------------------
(*
 * TLA+ specification of PariNS bounded in-flight coalescing, foreground
 * cancellation-to-fill handover, and bounded background refresh across:
 *   - src/flight.rs          (Hold::{new, leave, drop}, Flights::join)
 *   - src/resolver.rs        (Generation::flights, Waiting::{result, drop},
 *                             Resolver::{replace_cache, shutdown_refresh})
 *   - src/resolver/refresh.rs (Refresh::{schedule, cancel, shutdown},
 *                              Completion::drop)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Callers,                \* Set of foreground caller IDs, e.g. {1, 2}
    MAX_FLIGHTS,            \* Upper bound on allocated flights
    MAX_WAITERS,            \* CoalescingConfig::max_waiters
    MAX_EPOCH,              \* Maximum cache epoch within a generation
    MAX_GEN,                \* Maximum cache generation ID
    MAX_REFRESH_INFLIGHT,   \* PrefetchConfig::max_inflight
    MAX_RATE,               \* PrefetchConfig::rate_per_sec
    MAX_TICK,               \* Discrete deadline/clock bound
    ALLOW_PREFETCH,         \* Enable Refresh Purpose::Prefetch
    ALLOW_DELAYED_PIN,      \* Enable unlocked gap between pinning and joining
    ALLOW_CLOCK_EPOCH,      \* Enable discrete clock tick and cache invalidation interleavings
    ALLOW_FULL_SEARCH       \* Enable full interleaving vs compact chart mode

ASSUME MAX_FLIGHTS >= 2
    /\ MAX_WAITERS >= 2
    /\ MAX_EPOCH >= 1
    /\ MAX_GEN >= 1
    /\ MAX_REFRESH_INFLIGHT >= 1
    /\ MAX_RATE >= 1
    /\ MAX_TICK >= 1

VARIABLES
    currentGen,             \* 1..MAX_GEN
    genCacheEpoch,          \* [1..MAX_GEN -> 0..MAX_EPOCH]
    genFlightEpoch,         \* [1..MAX_GEN -> 0..MAX_EPOCH]
    genActiveFlight,        \* [1..MAX_GEN -> 0..MAX_FLIGHTS]
    genRefreshClosed,       \* [1..MAX_GEN -> BOOLEAN]
    genRefreshShutdown,     \* [1..MAX_GEN -> {"open", "draining", "done"}]
    genRefreshStarts,       \* [1..MAX_GEN -> 0..MAX_RATE]
    rActiveKeys,            \* SUBSET ((1..MAX_GEN) \X (0..MAX_EPOCH))
    rCooldownKeys,          \* SUBSET ((1..MAX_GEN) \X (0..MAX_EPOCH))
    clock,                  \* 0..MAX_TICK
    nextFlight,             \* 1..(MAX_FLIGHTS + 1)
    fStatus,                \* [1..MAX_FLIGHTS -> {"unused", "active", "done", "cancelled"}]
    fGen,                   \* [1..MAX_FLIGHTS -> 0..MAX_GEN]
    fEpoch,                 \* [1..MAX_FLIGHTS -> 0..MAX_EPOCH]
    fShared,                \* [1..MAX_FLIGHTS -> BOOLEAN]
    fSent,                  \* [1..MAX_FLIGHTS -> BOOLEAN]
    fHolds,                 \* [1..MAX_FLIGHTS -> 0..(MAX_WAITERS + 1)]
    fBornTick,              \* [1..MAX_FLIGHTS -> 0..MAX_TICK]
    fDeadline,              \* [1..MAX_FLIGHTS -> 0..MAX_TICK]
    fAdmitted,              \* [1..MAX_FLIGHTS -> BOOLEAN]
    rState,                 \* [1..MAX_FLIGHTS -> {"none", "creating", "spawned", "aborted"}]
    rPurpose,               \* [1..MAX_FLIGHTS -> {"none", "fill", "prefetch"}]
    rHoldsFlight,           \* [1..MAX_FLIGHTS -> BOOLEAN]
    cState,                 \* [Callers -> {"idle", "pinned", "waiting", "leaving_last"}]
    cGen,                   \* [Callers -> 0..MAX_GEN]
    cEpoch,                 \* [Callers -> 0..MAX_EPOCH]
    cFlight                 \* [Callers -> 0..MAX_FLIGHTS]

vars == <<
    currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
    genRefreshClosed, genRefreshShutdown, genRefreshStarts,
    rActiveKeys, rCooldownKeys, clock, nextFlight,
    fStatus, fGen, fEpoch, fShared, fSent, fHolds,
    fBornTick, fDeadline, fAdmitted,
    rState, rPurpose, rHoldsFlight,
    cState, cGen, cEpoch, cFlight
>>

FlightIds == 1..MAX_FLIGHTS
GenIds == 1..MAX_GEN
EpochIds == 0..MAX_EPOCH
KeyPairs == GenIds \X EpochIds

ActiveCount(g) ==
    Cardinality({f \in FlightIds : rState[f] /= "none" /\ fGen[f] = g})

ActiveRefreshHasKey(g, e) ==
    <<g, e>> \in rActiveKeys

CooldownHasKey(g, e) ==
    <<g, e>> \in rCooldownKeys

RefreshSlotsFree(g) ==
    ActiveCount(g) < MAX_REFRESH_INFLIGHT /\ genRefreshStarts[g] < MAX_RATE

CanJoinExisting(g, e) ==
    /\ e = genFlightEpoch[g]
    /\ genActiveFlight[g] /= 0
    /\ LET f == genActiveFlight[g] IN
       /\ fStatus[f] = "active"
       /\ fHolds[f] > 0

(* Release one flight Hold drop without creating a new refresh *)
DropFlightHoldUpdate(f, releaseR) ==
    LET newHolds == fHolds[f] - 1 IN
    /\ fHolds' = [fHolds EXCEPT ![f] = newHolds]
    /\ fStatus' = [fStatus EXCEPT ![f] =
         IF newHolds = 0 /\ fStatus[f] = "active" THEN "cancelled" ELSE fStatus[f]]
    /\ IF releaseR THEN
         /\ rState' = [rState EXCEPT ![f] = "none"]
         /\ rPurpose' = [rPurpose EXCEPT ![f] = "none"]
         /\ rHoldsFlight' = [rHoldsFlight EXCEPT ![f] = FALSE]
       ELSE
         UNCHANGED <<rState, rPurpose, rHoldsFlight>>

Init ==
    /\ currentGen = 1
    /\ genCacheEpoch = [g \in GenIds |-> 0]
    /\ genFlightEpoch = [g \in GenIds |-> 0]
    /\ genActiveFlight = [g \in GenIds |-> 0]
    /\ genRefreshClosed = [g \in GenIds |-> FALSE]
    /\ genRefreshShutdown = [g \in GenIds |-> "open"]
    /\ genRefreshStarts = [g \in GenIds |-> 0]
    /\ rActiveKeys = {}
    /\ rCooldownKeys = {}
    /\ clock = 0
    /\ nextFlight = 1
    /\ fStatus = [f \in FlightIds |-> "unused"]
    /\ fGen = [f \in FlightIds |-> 0]
    /\ fEpoch = [f \in FlightIds |-> 0]
    /\ fShared = [f \in FlightIds |-> FALSE]
    /\ fSent = [f \in FlightIds |-> FALSE]
    /\ fHolds = [f \in FlightIds |-> 0]
    /\ fBornTick = [f \in FlightIds |-> 0]
    /\ fDeadline = [f \in FlightIds |-> 0]
    /\ fAdmitted = [f \in FlightIds |-> FALSE]
    /\ rState = [f \in FlightIds |-> "none"]
    /\ rPurpose = [f \in FlightIds |-> "none"]
    /\ rHoldsFlight = [f \in FlightIds |-> FALSE]
    /\ cState = [c \in Callers |-> "idle"]
    /\ cGen = [c \in Callers |-> 0]
    /\ cEpoch = [c \in Callers |-> 0]
    /\ cFlight = [c \in Callers |-> 0]

(* -------------------------------------------------------------------------- *)
(* Foreground request pinning and Flights::join                               *)
(* Maps to src/resolver.rs:512-518, 653-666 and src/flight.rs:99-140          *)
(* -------------------------------------------------------------------------- *)
CallerPin(c) ==
    /\ ALLOW_DELAYED_PIN
    /\ cState[c] = "idle"
    /\ (c = 1 \/ cState[1] /= "idle")
    /\ cState' = [cState EXCEPT ![c] = "pinned"]
    /\ cGen' = [cGen EXCEPT ![c] = currentGen]
    /\ cEpoch' = [cEpoch EXCEPT ![c] = genCacheEpoch[currentGen]]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight, cFlight
       >>

CallerJoin(c) ==
    /\ (IF ALLOW_DELAYED_PIN THEN cState[c] = "pinned" ELSE cState[c] = "idle")
    /\ (ALLOW_DELAYED_PIN \/ c = 1 \/ cState[1] /= "idle")
    /\ LET g == IF ALLOW_DELAYED_PIN THEN cGen[c] ELSE currentGen
           e == IF ALLOW_DELAYED_PIN THEN cEpoch[c] ELSE genCacheEpoch[currentGen]
       IN
       IF CanJoinExisting(g, e) THEN
           LET f == genActiveFlight[g] IN
           /\ fHolds[f] < MAX_WAITERS
           /\ fHolds' = [fHolds EXCEPT ![f] = fHolds[f] + 1]
           /\ cState' = [cState EXCEPT ![c] = "waiting"]
           /\ cGen' = [cGen EXCEPT ![c] = g]
           /\ cEpoch' = [cEpoch EXCEPT ![c] = e]
           /\ cFlight' = [cFlight EXCEPT ![c] = f]
           /\ UNCHANGED <<
               currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
               genRefreshClosed, genRefreshShutdown, genRefreshStarts,
               rActiveKeys, rCooldownKeys, clock, nextFlight,
               fStatus, fGen, fEpoch, fShared, fSent,
               fBornTick, fDeadline, fAdmitted,
               rState, rPurpose, rHoldsFlight
              >>
       ELSE
           /\ (ALLOW_FULL_SEARCH \/ nextFlight = 1 \/ (\E f0 \in FlightIds : fStatus[f0] = "active"))
           /\ ~(e = genFlightEpoch[g] /\ genActiveFlight[g] /= 0
                /\ fStatus[genActiveFlight[g]] = "active"
                /\ fHolds[genActiveFlight[g]] >= MAX_WAITERS)
           /\ nextFlight <= MAX_FLIGHTS
           /\ LET f == nextFlight
                  isStaleEpoch == e < genFlightEpoch[g]
              IN
              /\ nextFlight' = nextFlight + 1
              /\ fStatus' = [fStatus EXCEPT ![f] = "active"]
              /\ fGen' = [fGen EXCEPT ![f] = g]
              /\ fEpoch' = [fEpoch EXCEPT ![f] = e]
              /\ fShared' = [fShared EXCEPT ![f] = ~isStaleEpoch]
              /\ fSent' = [fSent EXCEPT ![f] = FALSE]
              /\ fHolds' = [fHolds EXCEPT ![f] = 1]
              /\ fBornTick' = [fBornTick EXCEPT ![f] = clock]
              /\ fDeadline' = [fDeadline EXCEPT ![f] = clock]
              /\ fAdmitted' = [fAdmitted EXCEPT ![f] = FALSE]
              /\ IF ~isStaleEpoch THEN
                     /\ genFlightEpoch' = [genFlightEpoch EXCEPT ![g] = e]
                     /\ genActiveFlight' = [genActiveFlight EXCEPT ![g] = f]
                 ELSE
                     UNCHANGED <<genFlightEpoch, genActiveFlight>>
              /\ cState' = [cState EXCEPT ![c] = "waiting"]
              /\ cGen' = [cGen EXCEPT ![c] = g]
              /\ cEpoch' = [cEpoch EXCEPT ![c] = e]
              /\ cFlight' = [cFlight EXCEPT ![c] = f]
              /\ UNCHANGED <<
                  currentGen, genCacheEpoch,
                  genRefreshClosed, genRefreshShutdown, genRefreshStarts,
                  rActiveKeys, rCooldownKeys, clock,
                  rState, rPurpose, rHoldsFlight
                 >>

CallerJoinRejected(c) ==
    /\ ALLOW_DELAYED_PIN
    /\ cState[c] = "pinned"
    /\ LET g == cGen[c]
           e == cEpoch[c]
       IN
       \/ (CanJoinExisting(g, e) /\ fHolds[genActiveFlight[g]] >= MAX_WAITERS)
       \/ (~CanJoinExisting(g, e) /\ nextFlight > MAX_FLIGHTS)
    /\ cState' = [cState EXCEPT ![c] = "idle"]
    /\ cGen' = [cGen EXCEPT ![c] = 0]
    /\ cEpoch' = [cEpoch EXCEPT ![c] = 0]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight, cFlight
       >>

(* -------------------------------------------------------------------------- *)
(* Shared upstream Exchange progress                                          *)
(* -------------------------------------------------------------------------- *)
FlightMarkSent(f) ==
    /\ fStatus[f] = "active"
    /\ ~fSent[f]
    /\ fSent' = [fSent EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

FlightComplete(f, admitted) ==
    /\ fStatus[f] = "active"
    /\ admitted \in BOOLEAN
    /\ ((ALLOW_FULL_SEARCH /\ (rState[f] /= "none" \/ fSent[f])) \/ admitted = TRUE)
    /\ fStatus' = [fStatus EXCEPT ![f] = "done"]
    /\ fAdmitted' = [fAdmitted EXCEPT ![f] = admitted]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline,
        rState, rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

(* -------------------------------------------------------------------------- *)
(* Foreground completion and cancellation (Waiting::result / Waiting::drop)   *)
(* Maps to src/flight.rs:54-78 and src/resolver.rs:800-827                    *)
(* -------------------------------------------------------------------------- *)
CallerFinishNormal(c) ==
    /\ cState[c] = "waiting"
    /\ LET f == cFlight[c] IN
       /\ fStatus[f] = "done"
       /\ DropFlightHoldUpdate(f, FALSE)
       /\ cState' = [cState EXCEPT ![c] = "idle"]
       /\ cGen' = [cGen EXCEPT ![c] = 0]
       /\ cEpoch' = [cEpoch EXCEPT ![c] = 0]
       /\ cFlight' = [cFlight EXCEPT ![c] = 0]
       /\ UNCHANGED <<
           currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
           genRefreshClosed, genRefreshShutdown, genRefreshStarts,
           rActiveKeys, rCooldownKeys, clock, nextFlight,
           fGen, fEpoch, fShared, fSent,
           fBornTick, fDeadline, fAdmitted
          >>

CallerCancelNotLast(c) ==
    /\ cState[c] = "waiting"
    /\ LET f == cFlight[c] IN
       /\ fHolds[f] > 1
       /\ DropFlightHoldUpdate(f, FALSE)
       /\ cState' = [cState EXCEPT ![c] = "idle"]
       /\ cGen' = [cGen EXCEPT ![c] = 0]
       /\ cEpoch' = [cEpoch EXCEPT ![c] = 0]
       /\ cFlight' = [cFlight EXCEPT ![c] = 0]
       /\ UNCHANGED <<
           currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
           genRefreshClosed, genRefreshShutdown, genRefreshStarts,
           rActiveKeys, rCooldownKeys, clock, nextFlight,
           fGen, fEpoch, fShared, fSent,
           fBornTick, fDeadline, fAdmitted
          >>

CallerCancelBecomesLast(c) ==
    /\ cState[c] = "waiting"
    /\ LET f == cFlight[c] IN
       /\ fHolds[f] = 1
       /\ cState' = [cState EXCEPT ![c] = "leaving_last"]
       /\ UNCHANGED <<
           currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
           genRefreshClosed, genRefreshShutdown, genRefreshStarts,
           rActiveKeys, rCooldownKeys, clock, nextFlight,
           fStatus, fGen, fEpoch, fShared, fSent, fHolds,
           fBornTick, fDeadline, fAdmitted,
           rState, rPurpose, rHoldsFlight,
           cGen, cEpoch, cFlight
          >>

LastWaiterDropUnsent(c) ==
    /\ cState[c] = "leaving_last"
    /\ LET f == cFlight[c] IN
       /\ ~fSent[f]
       /\ DropFlightHoldUpdate(f, FALSE)
       /\ cState' = [cState EXCEPT ![c] = "idle"]
       /\ cGen' = [cGen EXCEPT ![c] = 0]
       /\ cEpoch' = [cEpoch EXCEPT ![c] = 0]
       /\ cFlight' = [cFlight EXCEPT ![c] = 0]
       /\ UNCHANGED <<
           currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
           genRefreshClosed, genRefreshShutdown, genRefreshStarts,
           rActiveKeys, rCooldownKeys, clock, nextFlight,
           fGen, fEpoch, fShared, fSent,
           fBornTick, fDeadline, fAdmitted
          >>

LastWaiterHandoverBegin(c) ==
    /\ cState[c] = "leaving_last"
    /\ LET f == cFlight[c]
           g == cGen[c]
           e == cEpoch[c]
       IN
       /\ fSent[f]
       /\ cState' = [cState EXCEPT ![c] = "idle"]
       /\ cGen' = [cGen EXCEPT ![c] = 0]
       /\ cEpoch' = [cEpoch EXCEPT ![c] = 0]
       /\ cFlight' = [cFlight EXCEPT ![c] = 0]
       /\ IF /\ ~genRefreshClosed[g]
             /\ ~ActiveRefreshHasKey(g, e)
             /\ ~CooldownHasKey(g, e)
             /\ RefreshSlotsFree(g)
             /\ rState[f] = "none"
          THEN
             /\ rActiveKeys' = rActiveKeys \cup {<<g, e>>}
             /\ genRefreshStarts' = [genRefreshStarts EXCEPT ![g] = genRefreshStarts[g] + 1]
             /\ rState' = [rState EXCEPT ![f] = "creating"]
             /\ rPurpose' = [rPurpose EXCEPT ![f] = "fill"]
             /\ rHoldsFlight' = [rHoldsFlight EXCEPT ![f] = TRUE]
             /\ UNCHANGED <<
                 currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
                 genRefreshClosed, genRefreshShutdown,
                 rCooldownKeys, clock, nextFlight,
                 fStatus, fGen, fEpoch, fShared, fSent, fHolds,
                 fBornTick, fDeadline, fAdmitted
                >>
          ELSE
             /\ DropFlightHoldUpdate(f, FALSE)
             /\ UNCHANGED <<
                 currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
                 genRefreshClosed, genRefreshShutdown, genRefreshStarts,
                 rActiveKeys, rCooldownKeys, clock, nextFlight,
                 fGen, fEpoch, fShared, fSent,
                 fBornTick, fDeadline, fAdmitted
                >>

(* -------------------------------------------------------------------------- *)
(* Background Refresh::{schedule, cancel, shutdown} & Completion::drop        *)
(* Maps to src/resolver/refresh.rs:74-223 and src/resolver.rs:573-608         *)
(* -------------------------------------------------------------------------- *)
PrefetchBegin ==
    /\ ALLOW_PREFETCH
    /\ LET g == currentGen
           e == genCacheEpoch[g]
       IN
       /\ ~genRefreshClosed[g]
       /\ ~ActiveRefreshHasKey(g, e)
       /\ ~CooldownHasKey(g, e)
       /\ RefreshSlotsFree(g)
       /\ IF CanJoinExisting(g, e) THEN
              LET f == genActiveFlight[g] IN
              /\ fHolds[f] < MAX_WAITERS
              /\ rState[f] = "none"
              /\ fHolds' = [fHolds EXCEPT ![f] = fHolds[f] + 1]
              /\ rActiveKeys' = rActiveKeys \cup {<<g, e>>}
              /\ genRefreshStarts' = [genRefreshStarts EXCEPT ![g] = genRefreshStarts[g] + 1]
              /\ rState' = [rState EXCEPT ![f] = "creating"]
              /\ rPurpose' = [rPurpose EXCEPT ![f] = "prefetch"]
              /\ rHoldsFlight' = [rHoldsFlight EXCEPT ![f] = TRUE]
              /\ UNCHANGED <<
                  currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
                  genRefreshClosed, genRefreshShutdown,
                  rCooldownKeys, clock, nextFlight,
                  fStatus, fGen, fEpoch, fShared, fSent,
                  fBornTick, fDeadline, fAdmitted,
                  cState, cGen, cEpoch, cFlight
                 >>
          ELSE
              /\ ~(e = genFlightEpoch[g] /\ genActiveFlight[g] /= 0
                   /\ fStatus[genActiveFlight[g]] = "active"
                   /\ fHolds[genActiveFlight[g]] >= MAX_WAITERS)
              /\ nextFlight <= MAX_FLIGHTS
              /\ LET f == nextFlight
                     isStaleEpoch == e < genFlightEpoch[g]
                 IN
                 /\ nextFlight' = nextFlight + 1
                 /\ fStatus' = [fStatus EXCEPT ![f] = "active"]
                 /\ fGen' = [fGen EXCEPT ![f] = g]
                 /\ fEpoch' = [fEpoch EXCEPT ![f] = e]
                 /\ fShared' = [fShared EXCEPT ![f] = ~isStaleEpoch]
                 /\ fSent' = [fSent EXCEPT ![f] = FALSE]
                 /\ fHolds' = [fHolds EXCEPT ![f] = 1]
                 /\ fBornTick' = [fBornTick EXCEPT ![f] = clock]
                 /\ fDeadline' = [fDeadline EXCEPT ![f] = clock]
                 /\ fAdmitted' = [fAdmitted EXCEPT ![f] = FALSE]
                 /\ IF ~isStaleEpoch THEN
                        /\ genFlightEpoch' = [genFlightEpoch EXCEPT ![g] = e]
                        /\ genActiveFlight' = [genActiveFlight EXCEPT ![g] = f]
                    ELSE
                        UNCHANGED <<genFlightEpoch, genActiveFlight>>
                 /\ rActiveKeys' = rActiveKeys \cup {<<g, e>>}
                 /\ genRefreshStarts' = [genRefreshStarts EXCEPT ![g] = genRefreshStarts[g] + 1]
                 /\ rState' = [rState EXCEPT ![f] = "creating"]
                 /\ rPurpose' = [rPurpose EXCEPT ![f] = "prefetch"]
                 /\ rHoldsFlight' = [rHoldsFlight EXCEPT ![f] = TRUE]
                 /\ UNCHANGED <<
                     currentGen, genCacheEpoch,
                     genRefreshClosed, genRefreshShutdown,
                     rCooldownKeys, clock,
                     cState, cGen, cEpoch, cFlight
                    >>

RefreshScheduleSpawn(f) ==
    /\ rState[f] = "creating"
    /\ LET g == fGen[f]
           e == fEpoch[f]
       IN
       IF ~genRefreshClosed[g] THEN
           /\ rState' = [rState EXCEPT ![f] = "spawned"]
           /\ UNCHANGED <<
               currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
               genRefreshClosed, genRefreshShutdown, genRefreshStarts,
               rActiveKeys, rCooldownKeys, clock, nextFlight,
               fStatus, fGen, fEpoch, fShared, fSent, fHolds,
               fBornTick, fDeadline, fAdmitted,
               rPurpose, rHoldsFlight,
               cState, cGen, cEpoch, cFlight
              >>
       ELSE
           /\ rActiveKeys' = rActiveKeys \ {<<g, e>>}
           /\ DropFlightHoldUpdate(f, TRUE)
           /\ UNCHANGED <<
               currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
               genRefreshClosed, genRefreshShutdown, genRefreshStarts,
               rCooldownKeys, clock, nextFlight,
               fGen, fEpoch, fShared, fSent,
               fBornTick, fDeadline, fAdmitted,
               cState, cGen, cEpoch, cFlight
              >>

RefreshWorkFactoryPanic(f) ==
    /\ ALLOW_FULL_SEARCH
    /\ rState[f] = "creating"
    /\ rActiveKeys' = rActiveKeys \ {<<fGen[f], fEpoch[f]>>}
    /\ DropFlightHoldUpdate(f, TRUE)
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rCooldownKeys, clock, nextFlight,
        fGen, fEpoch, fShared, fSent,
        fBornTick, fDeadline, fAdmitted,
        cState, cGen, cEpoch, cFlight
       >>

RefreshTaskFinish(f) ==
    /\ rState[f] = "spawned"
    /\ fStatus[f] = "done"
    /\ LET g == fGen[f]
           e == fEpoch[f]
       IN
       /\ rActiveKeys' = rActiveKeys \ {<<g, e>>}
       /\ rCooldownKeys' =
            IF ~fAdmitted[f] /\ ~genRefreshClosed[g]
            THEN rCooldownKeys \cup {<<g, e>>}
            ELSE rCooldownKeys
       /\ DropFlightHoldUpdate(f, TRUE)
       /\ UNCHANGED <<
           currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
           genRefreshClosed, genRefreshShutdown, genRefreshStarts,
           clock, nextFlight,
           fGen, fEpoch, fShared, fSent,
           fBornTick, fDeadline, fAdmitted,
           cState, cGen, cEpoch, cFlight
          >>

RefreshTaskAbortedDrop(f) ==
    /\ rState[f] = "aborted"
    /\ rActiveKeys' = rActiveKeys \ {<<fGen[f], fEpoch[f]>>}
    /\ DropFlightHoldUpdate(f, TRUE)
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rCooldownKeys, clock, nextFlight,
        fGen, fEpoch, fShared, fSent,
        fBornTick, fDeadline, fAdmitted,
        cState, cGen, cEpoch, cFlight
       >>

RefreshShutdownStart(g) ==
    /\ g <= currentGen
    /\ (g = currentGen \/ genRefreshShutdown[currentGen] /= "open")
    /\ (\E f \in FlightIds : fGen[f] = g)
    /\ genRefreshShutdown[g] = "open"
    /\ (ALLOW_FULL_SEARCH \/ \E f \in FlightIds : fGen[f] = g /\ fStatus[f] = "active")
    /\ genRefreshClosed' = [genRefreshClosed EXCEPT ![g] = TRUE]
    /\ genRefreshShutdown' = [genRefreshShutdown EXCEPT ![g] = "draining"]
    /\ rState' = [f \in FlightIds |->
         IF fGen[f] = g /\ rState[f] = "spawned" THEN "aborted" ELSE rState[f]]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshStarts, rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

RefreshShutdownFinish(g) ==
    /\ genRefreshShutdown[g] = "draining"
    /\ (\A f \in FlightIds : fGen[f] = g => rState[f] \notin {"spawned", "aborted"})
    /\ ActiveCount(g) = 0
    /\ genRefreshShutdown' = [genRefreshShutdown EXCEPT ![g] = "done"]
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

(* -------------------------------------------------------------------------- *)
(* Cache invalidation, cache generation replacement, and discrete clock       *)
(* -------------------------------------------------------------------------- *)
CacheInvalidate ==
    /\ ALLOW_CLOCK_EPOCH
    /\ ((\E f \in FlightIds : fGen[f] = currentGen) \/ (\E c \in Callers : cState[c] = "pinned" /\ cGen[c] = currentGen))
    /\ genCacheEpoch[currentGen] < MAX_EPOCH
    /\ genCacheEpoch' = [genCacheEpoch EXCEPT ![currentGen] = @ + 1]
    /\ UNCHANGED <<
        currentGen, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

ReplaceCache ==
    /\ currentGen < MAX_GEN
    /\ genRefreshShutdown[currentGen] = "open"
    /\ (\E f \in FlightIds : fGen[f] = currentGen)
    /\ genRefreshClosed' = [genRefreshClosed EXCEPT ![currentGen] = TRUE]
    /\ rState' = [f \in FlightIds |->
         IF fGen[f] = currentGen /\ rState[f] = "spawned" THEN "aborted" ELSE rState[f]]
    /\ currentGen' = currentGen + 1
    /\ UNCHANGED <<
        genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, clock, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

TickAdvance ==
    /\ ALLOW_CLOCK_EPOCH
    /\ clock < MAX_TICK
    /\ (\E f \in FlightIds : fStatus[f] = "active")
    /\ clock' = clock + 1
    /\ UNCHANGED <<
        currentGen, genCacheEpoch, genFlightEpoch, genActiveFlight,
        genRefreshClosed, genRefreshShutdown, genRefreshStarts,
        rActiveKeys, rCooldownKeys, nextFlight,
        fStatus, fGen, fEpoch, fShared, fSent, fHolds,
        fBornTick, fDeadline, fAdmitted,
        rState, rPurpose, rHoldsFlight,
        cState, cGen, cEpoch, cFlight
       >>

Done ==
    /\ (\A c \in Callers : cState[c] = "idle")
    /\ (\A f \in FlightIds : rState[f] = "none")
    /\ (\A g \in GenIds : genRefreshShutdown[g] /= "draining")
    /\ UNCHANGED vars

Next ==
    \/ (\E c \in Callers : CallerPin(c))
    \/ (\E c \in Callers : CallerJoin(c))
    \/ (\E c \in Callers : CallerJoinRejected(c))
    \/ (\E f \in FlightIds : FlightMarkSent(f))
    \/ (\E f \in FlightIds, adm \in BOOLEAN : FlightComplete(f, adm))
    \/ (\E c \in Callers : CallerFinishNormal(c))
    \/ (\E c \in Callers : CallerCancelNotLast(c))
    \/ (\E c \in Callers : CallerCancelBecomesLast(c))
    \/ (\E c \in Callers : LastWaiterDropUnsent(c))
    \/ (\E c \in Callers : LastWaiterHandoverBegin(c))
    \/ PrefetchBegin
    \/ (\E f \in FlightIds : RefreshScheduleSpawn(f))
    \/ (\E f \in FlightIds : RefreshWorkFactoryPanic(f))
    \/ (\E f \in FlightIds : RefreshTaskFinish(f))
    \/ (\E f \in FlightIds : RefreshTaskAbortedDrop(f))
    \/ (\E g \in GenIds : RefreshShutdownStart(g))
    \/ (\E g \in GenIds : RefreshShutdownFinish(g))
    \/ CacheInvalidate
    \/ ReplaceCache
    \/ TickAdvance
    \/ Done

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Core Safety Invariants                                                     *)
(* -------------------------------------------------------------------------- *)
TypeOK ==
    /\ currentGen \in GenIds
    /\ genCacheEpoch \in [GenIds -> EpochIds]
    /\ genFlightEpoch \in [GenIds -> EpochIds]
    /\ genActiveFlight \in [GenIds -> (0..MAX_FLIGHTS)]
    /\ genRefreshClosed \in [GenIds -> BOOLEAN]
    /\ genRefreshShutdown \in [GenIds -> {"open", "draining", "done"}]
    /\ genRefreshStarts \in [GenIds -> (0..MAX_RATE)]
    /\ rActiveKeys \subseteq KeyPairs
    /\ rCooldownKeys \subseteq KeyPairs
    /\ clock \in (0..MAX_TICK)
    /\ nextFlight \in (1..(MAX_FLIGHTS + 1))
    /\ fStatus \in [FlightIds -> {"unused", "active", "done", "cancelled"}]
    /\ fGen \in [FlightIds -> (0..MAX_GEN)]
    /\ fEpoch \in [FlightIds -> EpochIds]
    /\ fShared \in [FlightIds -> BOOLEAN]
    /\ fSent \in [FlightIds -> BOOLEAN]
    /\ fHolds \in [FlightIds -> (0..(MAX_WAITERS + 1))]
    /\ fBornTick \in [FlightIds -> (0..MAX_TICK)]
    /\ fDeadline \in [FlightIds -> (0..MAX_TICK)]
    /\ fAdmitted \in [FlightIds -> BOOLEAN]
    /\ rState \in [FlightIds -> {"none", "creating", "spawned", "aborted"}]
    /\ rPurpose \in [FlightIds -> {"none", "fill", "prefetch"}]
    /\ rHoldsFlight \in [FlightIds -> BOOLEAN]
    /\ cState \in [Callers -> {"idle", "pinned", "waiting", "leaving_last"}]
    /\ cGen \in [Callers -> (0..MAX_GEN)]
    /\ cEpoch \in [Callers -> EpochIds]
    /\ cFlight \in [Callers -> (0..MAX_FLIGHTS)]

(* 1. Unique active fill per shared (gen, epoch) key and unique active refresh key *)
InvUniqueActiveFillPerKey ==
    /\ \A f1, f2 \in FlightIds :
         (f1 /= f2 /\ fStatus[f1] = "active" /\ fStatus[f2] = "active"
          /\ fShared[f1] /\ fShared[f2])
         => ~(fGen[f1] = fGen[f2] /\ fEpoch[f1] = fEpoch[f2])
    /\ \A f1, f2 \in FlightIds :
         (f1 /= f2 /\ rState[f1] /= "none" /\ rState[f2] /= "none")
         => ~(fGen[f1] = fGen[f2] /\ fEpoch[f1] = fEpoch[f2])

(* 2. Foreground cancellation does not poison shared flights; last waiter hands over sent fills *)
InvCancelSafetyAndLastWaiterHandover ==
    /\ \A c \in Callers :
         cState[c] \in {"waiting", "leaving_last"} =>
           fStatus[cFlight[c]] \in {"active", "done"}
    /\ \A f \in FlightIds :
         rState[f] \in {"creating", "spawned"} =>
           fStatus[f] \in {"active", "done"}
    /\ \A f \in FlightIds :
         fStatus[f] = "active" => fHolds[f] >= 1
    /\ \A f \in FlightIds :
         Cardinality({c \in Callers : cState[c] = "leaving_last" /\ cFlight[c] = f}) <= 1
    /\ \A f \in FlightIds :
         (rState[f] /= "none" /\ rPurpose[f] = "fill") => fSent[f]

(* 3. Hold and bounded Refresh capacity counts never leak or exceed configured limits *)
InvHoldAndRefreshCapacityExact ==
    /\ \A f \in FlightIds :
         fHolds[f] =
           Cardinality({c \in Callers : cState[c] \in {"waiting", "leaving_last"} /\ cFlight[c] = f})
           + (IF rHoldsFlight[f] THEN 1 ELSE 0)
    /\ \A f \in FlightIds : fHolds[f] <= MAX_WAITERS
    /\ \A g \in GenIds :
         ActiveCount(g) = Cardinality({f \in FlightIds : rState[f] /= "none" /\ fGen[f] = g})
    /\ \A g \in GenIds :
         ActiveCount(g) <= MAX_REFRESH_INFLIGHT /\ genRefreshStarts[g] <= MAX_RATE
    /\ rActiveKeys \cap rCooldownKeys = {}

(* 4. Refresh::shutdown converges only after active slots and creating/spawned completions drain *)
InvShutdownConvergence ==
    /\ \A g \in GenIds :
         (genRefreshShutdown[g] = "done") => (genRefreshClosed[g] /\ ActiveCount(g) = 0)
    /\ \A g \in GenIds :
         genRefreshClosed[g] => (\A f \in FlightIds : fGen[f] = g => rState[f] /= "spawned")

(* 5. Single-deadline preservation and epoch/generation isolation *)
InvDeadlineAndGenerationIsolation ==
    /\ \A c \in Callers :
         cState[c] \in {"waiting", "leaving_last"} =>
           (cGen[c] = fGen[cFlight[c]] /\ cEpoch[c] = fEpoch[cFlight[c]])
    /\ \A f \in FlightIds :
         fStatus[f] /= "unused" => fDeadline[f] = fBornTick[f]
    /\ \A g \in GenIds :
         (g < currentGen) => genRefreshClosed[g]

NoDeadlock == TRUE

================================================================================
