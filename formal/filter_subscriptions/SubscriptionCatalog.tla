-------------------------- MODULE SubscriptionCatalog --------------------------
(*
 * TLA+ specification of PariNS filter subscription catalog durability,
 * two-version root retention, WorkPin protection, and worker commit fencing:
 *   - src/filter_subscriptions/store.rs
 *       (install_object, pin/WorkPin, commit_batch_with_check,
 *        commit_catalog_with_check, CommitOutcome::CommittedUncertain,
 *        reconcile_sync, collect_preserving, collect_orphans, open_preserving)
 *   - src/filter_subscriptions/service.rs
 *       (publish_config, sync_roots, observe_store)
 *   - src/filter_subscriptions/service/operations.rs
 *       (begin, fetch_source, commit, fail)
 *)
EXTENDS Naturals

CONSTANTS
    Sources,     \* e.g. {"f1"} or {"f1", "f2"}
    Objects,     \* e.g. {"o1", "o2"}
    MAX_CFG,
    MAX_CREV

ASSUME MAX_CFG >= 2 /\ MAX_CREV >= 2

VARIABLES
    objectsOnDisk,               \* SUBSET Objects: files durable in objects/<sha256>.txt
    catRecords,                  \* [Sources -> Objects \cup {"none"}]
    catCurrent,                  \* SUBSET Sources
    catPrevious,                 \* SUBSET Sources
    catContentRev,               \* 0..MAX_CREV
    diskCatRecords,              \* [Sources -> Objects \cup {"none"}]
    diskCatCurrent,              \* SUBSET Sources
    diskCatPrevious,             \* SUBSET Sources
    diskContentRev,              \* 0..MAX_CREV
    uncertain,                   \* BOOLEAN (post-rename sync_dir failed)
    expectedLiveSources,         \* SUBSET Sources (sources with object currently in current \cup previous)
    cfgRev,                      \* 1..MAX_CFG (service config revision)
    workStep,                    \* {"idle", "staged", "pinned"}
    workSource,                  \* Sources
    workObj,                     \* Objects \cup {"none"}
    workCfgRev,                  \* 0..MAX_CFG
    workContentRev,              \* 0..MAX_CREV
    lastMutUncertain,            \* BOOLEAN (whether any mutating store op ran while uncertain=TRUE)
    lastCommitExpectedCfgRev,
    lastCommitObservedCfgRev,
    lastCommitExpectedCrev,
    lastCommitObservedCrev

vars == <<
    objectsOnDisk,
    catRecords, catCurrent, catPrevious, catContentRev,
    diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
    uncertain, expectedLiveSources, cfgRev,
    workStep, workSource, workObj, workCfgRev, workContentRev,
    lastMutUncertain,
    lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
    lastCommitExpectedCrev, lastCommitObservedCrev
>>

DefaultSrc == CHOOSE s \in Sources : TRUE

Init ==
    /\ objectsOnDisk = {}
    /\ catRecords = [s \in Sources |-> "none"]
    /\ catCurrent = {DefaultSrc}
    /\ catPrevious = {}
    /\ catContentRev = 0
    /\ diskCatRecords = [s \in Sources |-> "none"]
    /\ diskCatCurrent = {DefaultSrc}
    /\ diskCatPrevious = {}
    /\ diskContentRev = 0
    /\ uncertain = FALSE
    /\ expectedLiveSources = {}
    /\ cfgRev = 1
    /\ workStep = "idle"
    /\ workSource = DefaultSrc
    /\ workObj = "none"
    /\ workCfgRev = 0
    /\ workContentRev = 0
    /\ lastMutUncertain = FALSE
    /\ lastCommitExpectedCfgRev = 0
    /\ lastCommitObservedCfgRev = 0
    /\ lastCommitExpectedCrev = 0
    /\ lastCommitObservedCrev = 0

(* -------------------------------------------------------------------------- *)
(* 1. Service::begin opens worker lease and snapshots revisions               *)
(* Maps to src/filter_subscriptions/service/operations.rs:77-248              *)
(* -------------------------------------------------------------------------- *)
WorkerBegin(s) ==
    /\ s \in Sources
    /\ workStep = "idle"
    /\ ~uncertain
    /\ catContentRev < MAX_CREV
    /\ workStep' = "staged"
    /\ workSource' = s
    /\ workObj' = "none"
    /\ workCfgRev' = cfgRev
    /\ workContentRev' = catContentRev
    /\ UNCHANGED <<
        objectsOnDisk,
        catRecords, catCurrent, catPrevious, catContentRev,
        diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
        uncertain, expectedLiveSources, cfgRev, lastMutUncertain,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 2. Store::install_object + Store::pin (objects-before-catalog + WorkPin)   *)
(* Maps to store.rs:352-410, 575-601 and operations.rs:490-507                *)
(* -------------------------------------------------------------------------- *)
WorkerInstallAndPin(obj) ==
    /\ workStep = "staged"
    /\ ~uncertain
    /\ obj \in Objects
    /\ obj /= catRecords[workSource]
    /\ objectsOnDisk' = objectsOnDisk \cup {obj}
    /\ workStep' = "pinned"
    /\ workObj' = obj
    /\ UNCHANGED <<
        catRecords, catCurrent, catPrevious, catContentRev,
        diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
        uncertain, expectedLiveSources, cfgRev,
        workSource, workCfgRev, workContentRev, lastMutUncertain,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 3. Service::commit -> Store::commit_batch_with_check                       *)
(* Maps to operations.rs:512-587 and store.rs:421-463, 662-710                *)
(* Checks !uncertain, config revision, and content_revision before committing.*)
(* Post-rename directory sync may succeed (syncOk=TRUE) or fail (uncertain).  *)
(* -------------------------------------------------------------------------- *)
WorkerCommit(syncOk) ==
    /\ workStep = "pinned"
    /\ ~uncertain
    /\ workCfgRev = cfgRev
    /\ workContentRev = catContentRev
    /\ workObj \in objectsOnDisk                 \* verified_object check
    /\ catContentRev < MAX_CREV
    /\ syncOk \in BOOLEAN
    /\ LET nextRecords == [catRecords EXCEPT ![workSource] = workObj]
           nextCrev == catContentRev + 1
           nextLive == expectedLiveSources \cup
                       (IF workSource \in (catCurrent \cup catPrevious) THEN {workSource} ELSE {})
       IN /\ catRecords' = nextRecords
          /\ catContentRev' = nextCrev
          /\ diskCatRecords' = nextRecords
          /\ diskContentRev' = nextCrev
          /\ expectedLiveSources' = nextLive
          /\ uncertain' = ~syncOk
          /\ lastMutUncertain' = uncertain
    /\ lastCommitExpectedCfgRev' = workCfgRev
    /\ lastCommitObservedCfgRev' = cfgRev
    /\ lastCommitExpectedCrev' = workContentRev
    /\ lastCommitObservedCrev' = catContentRev
    /\ workStep' = "idle"
    /\ workObj' = "none"
    /\ workCfgRev' = 0
    /\ workContentRev' = 0
    /\ UNCHANGED <<
        objectsOnDisk, catCurrent, catPrevious,
        diskCatCurrent, diskCatPrevious, cfgRev, workSource
       >>

(* -------------------------------------------------------------------------- *)
(* 4. Pre-rename commit failure (write/rename error before fs::rename)        *)
(* Leaves catalog.json and in-memory catalog untouched; drops WorkPin.        *)
(* -------------------------------------------------------------------------- *)
WorkerPreRenameFail ==
    /\ workStep \in {"staged", "pinned"}
    /\ workStep' = "idle"
    /\ workObj' = "none"
    /\ workCfgRev' = 0
    /\ workContentRev' = 0
    /\ UNCHANGED <<
        objectsOnDisk,
        catRecords, catCurrent, catPrevious, catContentRev,
        diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
        uncertain, expectedLiveSources, cfgRev, workSource, lastMutUncertain,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 5. Store::reconcile_sync clears CommittedUncertain after dir fsync         *)
(* Maps to src/filter_subscriptions/store.rs:645-653                          *)
(* -------------------------------------------------------------------------- *)
ReconcileSync ==
    /\ uncertain
    /\ uncertain' = FALSE
    /\ catRecords' = diskCatRecords
    /\ catCurrent' = diskCatCurrent
    /\ catPrevious' = diskCatPrevious
    /\ catContentRev' = diskContentRev
    /\ UNCHANGED <<
        objectsOnDisk,
        diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
        expectedLiveSources, cfgRev,
        workStep, workSource, workObj, workCfgRev, workContentRev,
        lastMutUncertain,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 6. Service::publish_config + Store::set_config                             *)
(* Updates cfgRev, shifts current -> previous, and syncs catalog roots.       *)
(* Maps to service.rs:607-716 and store.rs:861-882                            *)
(* -------------------------------------------------------------------------- *)
PublishConfig(nextCurr) ==
    /\ ~uncertain
    /\ nextCurr \subseteq Sources
    /\ nextCurr /= catCurrent
    /\ cfgRev < MAX_CFG
    /\ LET nextPrev == catCurrent
           nextLive == {s \in (nextCurr \cup nextPrev) : catRecords[s] /= "none"}
       IN /\ cfgRev' = cfgRev + 1
          /\ catCurrent' = nextCurr
          /\ catPrevious' = nextPrev
          /\ diskCatCurrent' = nextCurr
          /\ diskCatPrevious' = nextPrev
          /\ expectedLiveSources' = nextLive
          /\ lastMutUncertain' = uncertain
    /\ UNCHANGED <<
        objectsOnDisk, catRecords, catContentRev,
        diskCatRecords, diskContentRev, uncertain,
        workStep, workSource, workObj, workCfgRev, workContentRev,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 7. Store::collect_preserving + collect_orphans (dual-version & pin-safe)   *)
(* Maps to src/filter_subscriptions/store.rs:717-809                          *)
(* Evicts unreferenced unpinned records when desired, and removes unkept      *)
(* objects from objectsOnDisk.                                                *)
(* -------------------------------------------------------------------------- *)
CollectGarbage ==
    /\ ~uncertain
    /\ LET protectedSrc == catCurrent \cup catPrevious
           pinnedSet == IF workStep = "pinned" /\ workObj /= "none" THEN {workObj} ELSE {}
           keptSrc == {s \in Sources :
                           /\ catRecords[s] /= "none"
                           /\ (s \in protectedSrc \/ catRecords[s] \in pinnedSet)}
           nextRecords == [s \in Sources |-> IF s \in keptSrc THEN catRecords[s] ELSE "none"]
           recordsChanged == nextRecords /= catRecords
       IN /\ (~recordsChanged \/ (catContentRev < MAX_CREV /\ (workStep = "idle" \/ catContentRev + 1 < MAX_CREV)))
          /\ LET nextCrev == IF recordsChanged THEN catContentRev + 1 ELSE catContentRev
                 keepObjs == {nextRecords[s] : s \in Sources} \cup pinnedSet
                 nextObjs == objectsOnDisk \cap keepObjs
             IN /\ nextObjs /= objectsOnDisk \/ recordsChanged
                /\ catRecords' = nextRecords
                /\ diskCatRecords' = nextRecords
                /\ catContentRev' = nextCrev
                /\ diskContentRev' = nextCrev
                /\ objectsOnDisk' = nextObjs
                /\ lastMutUncertain' = uncertain
    /\ UNCHANGED <<
        catCurrent, catPrevious, diskCatCurrent, diskCatPrevious,
        uncertain, expectedLiveSources, cfgRev,
        workStep, workSource, workObj, workCfgRev, workContentRev,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

(* -------------------------------------------------------------------------- *)
(* 8. Process crash & Store::open_preserving recovery                         *)
(* Drops in-memory pins & incomplete worker state, reloads durable catalog.   *)
(* Maps to src/filter_subscriptions/store.rs:212-259                          *)
(* -------------------------------------------------------------------------- *)
CrashReopen ==
    /\ (workStep /= "idle" \/ uncertain)
    /\ catRecords' = diskCatRecords
    /\ catCurrent' = diskCatCurrent
    /\ catPrevious' = diskCatPrevious
    /\ catContentRev' = diskContentRev
    /\ uncertain' = FALSE
    /\ workStep' = "idle"
    /\ workObj' = "none"
    /\ workCfgRev' = 0
    /\ workContentRev' = 0
    /\ expectedLiveSources' = {s \in (diskCatCurrent \cup diskCatPrevious) : diskCatRecords[s] /= "none"}
    /\ UNCHANGED <<
        objectsOnDisk,
        diskCatRecords, diskCatCurrent, diskCatPrevious, diskContentRev,
        cfgRev, workSource, lastMutUncertain,
        lastCommitExpectedCfgRev, lastCommitObservedCfgRev,
        lastCommitExpectedCrev, lastCommitObservedCrev
       >>

Done ==
    /\ workStep = "idle"
    /\ ~uncertain
    /\ UNCHANGED vars

Next ==
    \/ (\E s \in Sources : WorkerBegin(s))
    \/ (\E obj \in Objects : WorkerInstallAndPin(obj))
    \/ (\E syncOk \in BOOLEAN : WorkerCommit(syncOk))
    \/ WorkerPreRenameFail
    \/ ReconcileSync
    \/ (\E nextCurr \in SUBSET Sources : PublishConfig(nextCurr))
    \/ CollectGarbage
    \/ CrashReopen
    \/ Done

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Core Safety Invariants                                                     *)
(* -------------------------------------------------------------------------- *)
TypeOK ==
    /\ objectsOnDisk \subseteq Objects
    /\ catRecords \in [Sources -> Objects \cup {"none"}]
    /\ diskCatRecords \in [Sources -> Objects \cup {"none"}]
    /\ catCurrent \subseteq Sources
    /\ catPrevious \subseteq Sources
    /\ diskCatCurrent \subseteq Sources
    /\ diskCatPrevious \subseteq Sources
    /\ catContentRev \in 0..MAX_CREV
    /\ diskContentRev \in 0..MAX_CREV
    /\ uncertain \in BOOLEAN
    /\ expectedLiveSources \subseteq Sources
    /\ cfgRev \in 1..MAX_CFG
    /\ workStep \in {"idle", "staged", "pinned"}
    /\ workSource \in Sources
    /\ workObj \in Objects \cup {"none"}
    /\ workCfgRev \in 0..MAX_CFG
    /\ workContentRev \in 0..MAX_CREV
    /\ lastMutUncertain \in BOOLEAN

InvObjectsBeforeCatalog ==
    /\ \A s \in Sources : catRecords[s] /= "none" => catRecords[s] \in objectsOnDisk
    /\ \A s \in Sources : diskCatRecords[s] /= "none" => diskCatRecords[s] \in objectsOnDisk

InvDurableCatalogIntegrity ==
    ~uncertain =>
        /\ catRecords = diskCatRecords
        /\ catCurrent = diskCatCurrent
        /\ catPrevious = diskCatPrevious
        /\ catContentRev = diskContentRev

InvUncertainBlocksMutationsAndGC ==
    ~lastMutUncertain

InvDualVersionRootsPreserved ==
    \A s \in expectedLiveSources :
        /\ catRecords[s] /= "none"
        /\ catRecords[s] \in objectsOnDisk

InvPinnedObjectsNeverCollected ==
    (workStep = "pinned" /\ workObj /= "none") => (workObj \in objectsOnDisk)

InvWorkerCommitFreshness ==
    /\ lastCommitExpectedCfgRev = lastCommitObservedCfgRev
    /\ lastCommitExpectedCrev = lastCommitObservedCrev

NoDeadlock == TRUE

================================================================================
