---- MODULE CacheFencingBudget ----
\* Formal TLA+ specification of PariNS cache epoch/generation fencing and independent positive/negative budgets.
\* Synced to commit: fde41cc7af6af2b4e909fcb5f168a403bd6f1f51
\*
\* Source mapping:
\*   Cache shard locking, lookup pin, deferred Drop accounting, admission, eviction & epoch fencing:
\*     - src/cache.rs (Entry::drop, Partition::fits_after_eviction, Cache::{identity, epoch, invalidation_token, remove, evict, lookup_inner, admit, admit_failure, place, invalidate})
\*     - src/cache/decision.rs (DecisionReason, StoreOutcome)
\*   Resolver generation & epoch capture:
\*     - src/resolver.rs (Generation, Resolver::{replace_cache, resolve_inner}, Exchange::run)
\*   Management token validation:
\*     - src/manage/mod.rs (/api/cache/invalidate checking cache.invalidation_token() == input.cache_token)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    MAX_POS_ENTRIES,     \* Positive partition entry cap per shard
    MAX_NEG_ENTRIES,     \* Negative partition entry cap per shard
    MAX_POS_BYTES,       \* Positive partition byte cap per shard
    MAX_NEG_BYTES,       \* Negative partition byte cap per shard
    MAX_EPOCH,           \* Max invalidation epoch within one Cache generation
    MAX_GEN,             \* Max Cache instance generation
    ALLOW_MULTI_CHARGE,  \* BOOLEAN: FALSE -> unit charge {1}; TRUE -> variable charges {1, 2}
    ALLOW_DIRECT_ADMIT,  \* BOOLEAN: enable concurrent DirectAdmit while an inflight miss is pending
    ALLOW_FULL_SEARCH    \* BOOLEAN: FALSE -> symmetry-reduced chart run (<= 500 states); TRUE -> full state search

Keys == {"k1", "k2"}
Parts == {"pos", "neg"}
NoneEntry == [present |-> FALSE, part |-> "pos", charge |-> 0, bornGen |-> 0, bornEpoch |-> 0]
NoInflight == [active |-> FALSE, gen |-> 0, capEpoch |-> 0, key |-> "k1", part |-> "pos", charge |-> 0]
NoPin == [active |-> FALSE, part |-> "pos", key |-> "k1", charge |-> 0, inLru |-> FALSE]

VARIABLES
    activeGen,            \* 1..MAX_GEN: active Resolver generation Cache instance
    epoch,                \* 0..MAX_EPOCH: Cache.epoch within activeGen
    slot,                 \* [Keys -> entry record] representing resident shard buckets
    lruPos,               \* Sequence of Keys in positive LRU (index 1 = oldest/LRU, last = MRU)
    lruNeg,               \* Sequence of Keys in negative LRU (index 1 = oldest/LRU, last = MRU)
    chargedPos,           \* Partition[0].charged (includes evicted entries still pinned by a reader)
    chargedNeg,           \* Partition[1].charged (includes evicted entries still pinned by a reader)
    pin,                  \* External reader Arc<Entry> held outside shard lock (lookup_inner -> drop)
    inflight,             \* Pending miss/refresh lookup carrying captured (gen, capEpoch)
    mgmtToken,            \* [gen: 1..MAX_GEN, ep: 0..MAX_EPOCH] captured by /api/cache/inspect
    posEvictedByNeg,      \* Latch set TRUE if a negative insertion ever evicts a positive entry
    crossGenInvalidated   \* Latch set TRUE if a stale-generation token ever clears the active cache

vars == <<
    activeGen, epoch, slot, lruPos, lruNeg,
    chargedPos, chargedNeg, pin, inflight, mgmtToken,
    posEvictedByNeg, crossGenInvalidated
>>

Charges == IF ALLOW_MULTI_CHARGE THEN {1, 2} ELSE {1}

RemoveFromSeq(seq, elem) ==
    SelectSeq(seq, LAMBDA x : x # elem)

TouchSeq(seq, elem) ==
    Append(RemoveFromSeq(seq, elem), elem)

\* Is entry k currently pinned by an external reader (Arc::strong_count == 3 vs == 2)?
IsPinned(k, p) ==
    pin.active /\ pin.inLru /\ pin.key = k

\* Mirror of Partition::fits_after_eviction (src/cache.rs:152-167):
\* Sums charges of unpinned entries in `order` (LRU->MRU) to decide if `charge` fits in `maxBytes`.
RECURSIVE FreeableBytes(_, _, _)
FreeableBytes(order, sl, p) ==
    IF order = <<>> THEN 0
    ELSE
        LET hd == Head(order)
            tl == Tail(order)
            contrib == IF ~IsPinned(hd, p) THEN sl[hd].charge ELSE 0
        IN contrib + FreeableBytes(tl, sl, p)

FitsAfterEviction(chargedNow, charge, order, sl, p, maxEntries, maxBytes) ==
    /\ charge <= maxBytes
    /\ maxEntries > 0
    /\ LET needed == IF chargedNow + charge > maxBytes THEN (chargedNow + charge) - maxBytes ELSE 0
       IN FreeableBytes(order, sl, p) >= needed

\* Mirror of place() eviction loop (src/cache.rs:1026-1043):
\* Pops from LRU head until Len(order) < maxEntries and chargedNow + charge <= maxBytes.
\* Note: if the LRU head is pinned, it leaves `lru` & `slot`, while its charge stays in `chargedNow` until ReaderDropPin!
RECURSIVE EvictStep(_, _, _, _, _, _, _)
EvictStep(order, sl, chargedNow, p, newCharge, maxEntries, maxBytes) ==
    IF /\ Len(order) < maxEntries
       /\ chargedNow + newCharge <= maxBytes
    THEN [order |-> order, sl |-> sl, charged |-> chargedNow, pinStillInLru |-> p.inLru]
    ELSE IF order = <<>> THEN
         [order |-> order, sl |-> sl, charged |-> chargedNow, pinStillInLru |-> p.inLru]
    ELSE
         LET vic == Head(order)
             rest == Tail(order)
             pinnedVic == p.active /\ p.inLru /\ p.key = vic
             nextCharged == IF pinnedVic THEN chargedNow ELSE chargedNow - sl[vic].charge
             nextPin == [p EXCEPT !.inLru = IF pinnedVic THEN FALSE ELSE @]
             nextSl == [sl EXCEPT ![vic] = NoneEntry]
         IN EvictStep(rest, nextSl, nextCharged, nextPin, newCharge, maxEntries, maxBytes)

\* Helper: apply superseding removal + partition placement inside shard lock (admit/admit_failure/place)
DoAdmit(k, part, charge, gen, ep, sl0, lp0, ln0, cp0, cn0, p0) ==
    \* Check if existing overlapping positive entry blocks admit_failure (src/cache.rs:950-954)
    IF part = "neg" /\ sl0[k].present /\ sl0[k].part = "pos" THEN
        \* Fresh positive entry blocks SERVFAIL/failure admission
        [ok |-> FALSE, sl |-> sl0, lp |-> lp0, ln |-> ln0, cp |-> cp0, cn |-> cn0, pin |-> p0]
    ELSE
        \* Step 1: supersede existing overlapping entry on the same key (src/cache.rs:834-846)
        LET had == sl0[k].present
            oldPart == sl0[k].part
            oldCharge == sl0[k].charge
            wasPinned == p0.active /\ p0.inLru /\ p0.key = k
            sl1 == IF had THEN [sl0 EXCEPT ![k] = NoneEntry] ELSE sl0
            lp1 == IF had /\ oldPart = "pos" THEN RemoveFromSeq(lp0, k) ELSE lp0
            ln1 == IF had /\ oldPart = "neg" THEN RemoveFromSeq(ln0, k) ELSE ln0
            cp1 == IF had /\ oldPart = "pos" /\ ~wasPinned THEN cp0 - oldCharge ELSE cp0
            cn1 == IF had /\ oldPart = "neg" /\ ~wasPinned THEN cn0 - oldCharge ELSE cn0
            p1 == IF had /\ wasPinned THEN [p0 EXCEPT !.inLru = FALSE] ELSE p0
            \* Step 2: check partition budget and fits_after_eviction (src/cache.rs:1005-1011)
            targetOrder == IF part = "pos" THEN lp1 ELSE ln1
            targetCharged == IF part = "pos" THEN cp1 ELSE cn1
            maxE == IF part = "pos" THEN MAX_POS_ENTRIES ELSE MAX_NEG_ENTRIES
            maxB == IF part = "pos" THEN MAX_POS_BYTES ELSE MAX_NEG_BYTES
        IN IF ~FitsAfterEviction(targetCharged, charge, targetOrder, sl1, p1, maxE, maxB) THEN
               [ok |-> FALSE, sl |-> sl1, lp |-> lp1, ln |-> ln1, cp |-> cp1, cn |-> cn1, pin |-> p1]
           ELSE
               LET ev == EvictStep(targetOrder, sl1, targetCharged, p1, charge, maxE, maxB)
                   newEntry == [present |-> TRUE, part |-> part, charge |-> charge, bornGen |-> gen, bornEpoch |-> ep]
                   sl2 == [ev.sl EXCEPT ![k] = newEntry]
                   lp2 == IF part = "pos" THEN Append(ev.order, k) ELSE lp1
                   ln2 == IF part = "neg" THEN Append(ev.order, k) ELSE ln1
                   cp2 == IF part = "pos" THEN ev.charged + charge ELSE cp1
                   cn2 == IF part = "neg" THEN ev.charged + charge ELSE cn1
                   p2 == [p1 EXCEPT !.inLru = ev.pinStillInLru]
               IN [ok |-> TRUE, sl |-> sl2, lp |-> lp2, ln |-> ln2, cp |-> cp2, cn |-> cn2, pin |-> p2]

TypeOK ==
    /\ activeGen \in 1..MAX_GEN
    /\ epoch \in 0..MAX_EPOCH
    /\ \A k \in Keys :
          /\ slot[k].present \in BOOLEAN
          /\ slot[k].part \in Parts
          /\ slot[k].charge \in (Charges \cup {0})
          /\ slot[k].bornGen \in 0..MAX_GEN
          /\ slot[k].bornEpoch \in 0..MAX_EPOCH
    /\ chargedPos \in 0..(MAX_POS_BYTES + 2)
    /\ chargedNeg \in 0..(MAX_NEG_BYTES + 2)
    /\ pin.active \in BOOLEAN
    /\ pin.part \in Parts
    /\ pin.key \in Keys
    /\ pin.charge \in (Charges \cup {0})
    /\ pin.inLru \in BOOLEAN
    /\ inflight.active \in BOOLEAN
    /\ inflight.gen \in 0..MAX_GEN
    /\ inflight.capEpoch \in 0..MAX_EPOCH
    /\ inflight.key \in Keys
    /\ inflight.part \in Parts
    /\ inflight.charge \in (Charges \cup {0})
    /\ mgmtToken.gen \in 1..MAX_GEN
    /\ mgmtToken.ep \in 0..MAX_EPOCH
    /\ posEvictedByNeg \in BOOLEAN
    /\ crossGenInvalidated \in BOOLEAN

Init ==
    /\ activeGen = 1
    /\ epoch = 0
    /\ slot = [k \in Keys |-> NoneEntry]
    /\ lruPos = <<>>
    /\ lruNeg = <<>>
    /\ chargedPos = 0
    /\ chargedNeg = 0
    /\ pin = NoPin
    /\ inflight = NoInflight
    /\ mgmtToken = [gen |-> 1, ep |-> 0]
    /\ posEvictedByNeg = FALSE
    /\ crossGenInvalidated = FALSE

\* ---------------------------------------------------------------------------
\* Resolver / Cache Actions
\* ---------------------------------------------------------------------------

\* Resolver::resolve_inner misses cache and captures (cache generation, epoch) (src/resolver.rs:512-518)
StartLookupMiss ==
    /\ ~inflight.active
    /\ \E k \in Keys, p \in Parts, c \in Charges :
        /\ (ALLOW_FULL_SEARCH \/ ((k = "k1" \/ slot["k1"].present) /\ (activeGen = 1 \/ k = "k1")))
        /\ inflight' = [active |-> TRUE, gen |-> activeGen, capEpoch |-> epoch, key |-> k, part |-> p, charge |-> c]
    /\ UNCHANGED <<
           activeGen, epoch, slot, lruPos, lruNeg,
           chargedPos, chargedNeg, pin, mgmtToken,
           posEvictedByNeg, crossGenInvalidated
       >>

\* Cache::lookup_inner hits resident entry, updates LRU, clones Arc<Entry> (src/cache.rs:572-608)
LookupPinReader ==
    /\ ~pin.active
    /\ \E k \in Keys :
        /\ slot[k].present
        /\ pin' = [active |-> TRUE, part |-> slot[k].part, key |-> k, charge |-> slot[k].charge, inLru |-> TRUE]
        /\ lruPos' = IF slot[k].part = "pos" THEN TouchSeq(lruPos, k) ELSE lruPos
        /\ lruNeg' = IF slot[k].part = "neg" THEN TouchSeq(lruNeg, k) ELSE lruNeg
    /\ UNCHANGED <<
           activeGen, epoch, slot, chargedPos, chargedNeg,
           inflight, mgmtToken, posEvictedByNeg, crossGenInvalidated
       >>

\* External reader drops cloned Arc<Entry> outside shard lock (Entry::drop, src/cache.rs:117-121)
ReaderDropPin ==
    /\ pin.active
    /\ chargedPos' = IF ~pin.inLru /\ pin.part = "pos" THEN chargedPos - pin.charge ELSE chargedPos
    /\ chargedNeg' = IF ~pin.inLru /\ pin.part = "neg" THEN chargedNeg - pin.charge ELSE chargedNeg
    /\ pin' = NoPin
    /\ UNCHANGED <<
           activeGen, epoch, slot, lruPos, lruNeg,
           inflight, mgmtToken, posEvictedByNeg, crossGenInvalidated
       >>

\* In-flight upstream response arrives and attempts admission under shard lock (src/cache.rs:784-790, 983-1085)
AdmitInflight ==
    /\ inflight.active
    /\ inflight' = NoInflight
    /\ IF inflight.gen # activeGen \/ inflight.capEpoch # epoch THEN
          \* Rejected by generation retirement or epoch fence (DecisionReason::EpochChanged)
          UNCHANGED <<
              activeGen, epoch, slot, lruPos, lruNeg,
              chargedPos, chargedNeg, pin, mgmtToken,
              posEvictedByNeg, crossGenInvalidated
          >>
       ELSE
          LET res == DoAdmit(
                  inflight.key, inflight.part, inflight.charge,
                  inflight.gen, inflight.capEpoch,
                  slot, lruPos, lruNeg, chargedPos, chargedNeg, pin
              )
              evictedPosCount ==
                  Cardinality({k \in Keys : slot[k].present /\ slot[k].part = "pos" /\ ~res.sl[k].present /\ k # inflight.key})
          IN /\ slot' = res.sl
             /\ lruPos' = res.lp
             /\ lruNeg' = res.ln
             /\ chargedPos' = res.cp
             /\ chargedNeg' = res.cn
             /\ pin' = res.pin
             /\ posEvictedByNeg' = (posEvictedByNeg \/ (inflight.part = "neg" /\ evictedPosCount > 0))
             /\ UNCHANGED <<activeGen, epoch, mgmtToken, crossGenInvalidated>>

\* Concurrent fresh lookup inserts directly at current (activeGen, epoch) to stress contention & eviction
DirectAdmit ==
    /\ ALLOW_DIRECT_ADMIT
    /\ \E k \in Keys, p \in Parts, c \in Charges :
        LET res == DoAdmit(k, p, c, activeGen, epoch, slot, lruPos, lruNeg, chargedPos, chargedNeg, pin)
            evictedPosCount ==
                Cardinality({x \in Keys : slot[x].present /\ slot[x].part = "pos" /\ ~res.sl[x].present /\ x # k})
        IN /\ res.ok \/ res.sl # slot \/ res.pin # pin
           /\ slot' = res.sl
           /\ lruPos' = res.lp
           /\ lruNeg' = res.ln
           /\ chargedPos' = res.cp
           /\ chargedNeg' = res.cn
           /\ pin' = res.pin
           /\ posEvictedByNeg' = (posEvictedByNeg \/ (p = "neg" /\ evictedPosCount > 0))
           /\ UNCHANGED <<activeGen, epoch, inflight, mgmtToken, crossGenInvalidated>>

\* Management /api/cache/inspect captures cache.invalidation_token() (src/cache.rs:360-366, manage/mod.rs:905)
CaptureMgmtToken ==
    /\ mgmtToken # [gen |-> activeGen, ep |-> epoch]
    /\ (ALLOW_FULL_SEARCH \/ activeGen = 1)
    /\ mgmtToken' = [gen |-> activeGen, ep |-> epoch]
    /\ UNCHANGED <<
           activeGen, epoch, slot, lruPos, lruNeg,
           chargedPos, chargedNeg, pin, inflight,
           posEvictedByNeg, crossGenInvalidated
       >>

\* Management /api/cache/invalidate validates token, increments epoch, clears buckets (src/manage/mod.rs:919-926, src/cache.rs:1116-1164)
\* Note: an evicted/invalidated entry still pinned by an external reader keeps its charge until ReaderDropPin!
InvalidateGlobal ==
    /\ epoch < MAX_EPOCH
    /\ mgmtToken.gen = activeGen
    /\ mgmtToken.ep = epoch
    /\ epoch' = epoch + 1
    /\ slot' = [k \in Keys |-> NoneEntry]
    /\ lruPos' = <<>>
    /\ lruNeg' = <<>>
    /\ chargedPos' = IF pin.active /\ pin.part = "pos" THEN pin.charge ELSE 0
    /\ chargedNeg' = IF pin.active /\ pin.part = "neg" THEN pin.charge ELSE 0
    /\ pin' = IF pin.active THEN [pin EXCEPT !.inLru = FALSE] ELSE pin
    /\ crossGenInvalidated' = (crossGenInvalidated \/ (mgmtToken.gen # activeGen))
    /\ UNCHANGED <<activeGen, inflight, mgmtToken, posEvictedByNeg>>

\* Resolver::replace_cache swaps to a fresh Cache instance (old pin & inflight keep old instance; old token cannot clear new cache) (src/resolver.rs:471-479)
ReplaceCacheInstance ==
    /\ activeGen < MAX_GEN
    /\ activeGen' = activeGen + 1
    /\ epoch' = 0
    /\ slot' = [k \in Keys |-> NoneEntry]
    /\ lruPos' = <<>>
    /\ lruNeg' = <<>>
    /\ chargedPos' = 0
    /\ chargedNeg' = 0
    /\ pin' = NoPin
    /\ UNCHANGED <<inflight, mgmtToken, posEvictedByNeg, crossGenInvalidated>>

Done ==
    /\ activeGen = MAX_GEN
    /\ (epoch = MAX_EPOCH \/ ~ALLOW_FULL_SEARCH)
    /\ ~inflight.active
    /\ ~pin.active
    /\ UNCHANGED vars

Next ==
    \/ StartLookupMiss
    \/ LookupPinReader
    \/ ReaderDropPin
    \/ AdmitInflight
    \/ DirectAdmit
    \/ CaptureMgmtToken
    \/ InvalidateGlobal
    \/ ReplaceCacheInstance
    \/ Done

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Core Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Epoch & generation fencing: no resident entry was born in an earlier epoch or retired Cache generation.
InvNoPreInvalidationAdmission ==
    \A k \in Keys :
        slot[k].present => (slot[k].bornGen = activeGen /\ slot[k].bornEpoch = epoch)

\* 2. Independent positive and negative budgets never exceed max_entries or max_bytes (including pinned-evicted bytes).
InvBudgetWithinLimits ==
    /\ Len(lruPos) <= MAX_POS_ENTRIES
    /\ Len(lruNeg) <= MAX_NEG_ENTRIES
    /\ chargedPos <= MAX_POS_BYTES
    /\ chargedNeg <= MAX_NEG_BYTES

\* 3. Deferred Entry::drop byte accounting matches resident entries plus evicted-but-pinned external reader entries.
InvChargeAccountingExact ==
    LET resPos ==
            (IF slot["k1"].present /\ slot["k1"].part = "pos" THEN slot["k1"].charge ELSE 0)
            + (IF slot["k2"].present /\ slot["k2"].part = "pos" THEN slot["k2"].charge ELSE 0)
        resNeg ==
            (IF slot["k1"].present /\ slot["k1"].part = "neg" THEN slot["k1"].charge ELSE 0)
            + (IF slot["k2"].present /\ slot["k2"].part = "neg" THEN slot["k2"].charge ELSE 0)
        pinEvictedPos == IF pin.active /\ ~pin.inLru /\ pin.part = "pos" THEN pin.charge ELSE 0
        pinEvictedNeg == IF pin.active /\ ~pin.inLru /\ pin.part = "neg" THEN pin.charge ELSE 0
    IN /\ chargedPos = resPos + pinEvictedPos
       /\ chargedNeg = resNeg + pinEvictedNeg

\* 4. Negative-partition admission never evicts a positive-partition entry from another key.
InvPartitionIsolation ==
    ~posEvictedByNeg

\* 5. Management invalidation token from an old Cache instance never clears a replacement Cache instance.
InvCrossInstanceTokenRejected ==
    ~crossGenInvalidated

====
