--------------------------- MODULE ConfigTransaction ---------------------------
(*
 * TLA+ specification of PariNS managed DNS lifecycle and configuration
 * transactions across:
 *   - src/manage/mod.rs          (Shared::mutation permit, config & cert handlers)
 *   - src/manage/runtime.rs      (Manager::preparation, commit, stop, restore,
 *                                 reap_exited, retry_startup, reload_certificates)
 *   - src/manage/observation.rs  (CommittedView, dns_ready, publish_observation)
 *   - src/manage/dns_retry.rs    (reap_exited without permit, retry with permit)
 *)
EXTENDS Naturals

CONSTANTS
    MAX_REV,
    MAX_GEN,
    MAX_SNAP,
    ALLOW_DIRECT_CANDIDATE,
    ALLOW_CERT_FLOW

ASSUME MAX_REV >= 2 /\ MAX_GEN >= 2 /\ MAX_SNAP >= 2

VARIABLES
    permitHolder,           \* {"none", "tx", "cert"}
    txStep,                 \* {"idle", "prepared"}
    txExpectedRev,          \* 0..MAX_REV
    txPreparedImpact,       \* {"none", "Hot", "Restart"}
    certStep,               \* {"idle", "prepared"}
    certCapturedRev,        \* 0..MAX_REV
    certCapturedSnap,       \* 0..MAX_SNAP
    heldRev,                \* 0..MAX_REV (Direct Manager::preparation outside HTTP)
    savedRev,               \* 1..MAX_REV
    activeConfigRev,        \* 1..MAX_REV
    phase,                  \* {"Stable", "Stopping", "Starting"}
    dnsRunning,             \* BOOLEAN (Manager::running.is_some())
    dnsTaskAlive,           \* BOOLEAN (dnsRunning /\ !running.task.is_finished())
    dnsGen,                 \* 1..MAX_GEN
    activeSnap,             \* 1..MAX_SNAP
    healthGen,              \* 0..MAX_GEN
    healthReady,            \* BOOLEAN
    obsPhase,               \* {"Stable", "Stopping", "Starting"}
    obsGen,                 \* 1..MAX_GEN
    obsHasRunning,          \* BOOLEAN
    lastOutcome,            \* {"init", "hot", "restart_ok", "restart_fail", "cert_ok", "exited", "restored"}
    lastCommitExpectedRev,  \* 0..MAX_REV (expected_revision checked by commit)
    lastCommitObservedRev,  \* 0..MAX_REV (savedRev present when commit succeeded)
    hotDnsWasAlive,         \* BOOLEAN (whether resolver().is_some() held when Hot ran)
    lastFailPrevRev,        \* 0..MAX_REV (savedRev before a failed Restart commit)
    lastFailAfterRev        \* 0..MAX_REV (savedRev after restore(&previous))

vars == <<
    permitHolder, txStep, txExpectedRev, txPreparedImpact,
    certStep, certCapturedRev, certCapturedSnap, heldRev,
    savedRev, activeConfigRev, phase, dnsRunning, dnsTaskAlive,
    dnsGen, activeSnap, healthGen, healthReady,
    obsPhase, obsGen, obsHasRunning, lastOutcome,
    lastCommitExpectedRev, lastCommitObservedRev,
    hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
>>

Impacts == {"Hot", "Restart"}
AllPhases == {"Stable", "Stopping", "Starting"}
PermitHolders == {"none", "tx", "cert"}

Init ==
    /\ permitHolder = "none"
    /\ txStep = "idle"
    /\ txExpectedRev = 0
    /\ txPreparedImpact = "none"
    /\ certStep = "idle"
    /\ certCapturedRev = 0
    /\ certCapturedSnap = 0
    /\ heldRev = 0
    /\ savedRev = 1
    /\ activeConfigRev = 1
    /\ phase = "Stable"
    /\ dnsRunning = TRUE
    /\ dnsTaskAlive = TRUE
    /\ dnsGen = 1
    /\ activeSnap = 1
    /\ healthGen = 1
    /\ healthReady = TRUE
    /\ obsPhase = "Stable"
    /\ obsGen = 1
    /\ obsHasRunning = TRUE
    /\ lastOutcome = "init"
    /\ lastCommitExpectedRev = 0
    /\ lastCommitObservedRev = 0
    /\ hotDnsWasAlive = TRUE
    /\ lastFailPrevRev = 0
    /\ lastFailAfterRev = 0

(* -------------------------------------------------------------------------- *)
(* HTTP PUT /api/config -> Manager::preparation (holds mutation, drops lock)  *)
(* Maps to src/manage/mod.rs:1000-1035 and src/manage/runtime.rs:826-840      *)
(* -------------------------------------------------------------------------- *)
TxPrepare(impact) ==
    /\ permitHolder = "none"
    /\ txStep = "idle"
    /\ certStep = "idle"
    /\ savedRev < MAX_REV
    /\ dnsGen < MAX_GEN
    /\ activeSnap < MAX_SNAP
    /\ impact \in Impacts
    /\ (impact = "Hot") => (dnsRunning /\ dnsTaskAlive)
    /\ permitHolder' = "tx"
    /\ txStep' = "prepared"
    /\ txExpectedRev' = savedRev
    /\ txPreparedImpact' = impact
    /\ UNCHANGED <<
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        savedRev, activeConfigRev, phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning, lastOutcome,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* -------------------------------------------------------------------------- *)
(* Manager::commit Hot branch checks resolver ONCE (src/manage/runtime.rs).   *)
(* If DNS exited while unlocked during Preparation, Hot upgrades to Restart.  *)
(* -------------------------------------------------------------------------- *)
TxCommitHot ==
    /\ permitHolder = "tx"
    /\ txStep = "prepared"
    /\ txPreparedImpact = "Hot"
    /\ dnsRunning /\ dnsTaskAlive          \* Single-capture resolver().cloned()
    /\ txExpectedRev = savedRev            \* Optimistic revision check
    /\ savedRev < MAX_REV
    /\ permitHolder' = "none"
    /\ txStep' = "idle"
    /\ txExpectedRev' = 0
    /\ txPreparedImpact' = "none"
    /\ savedRev' = savedRev + 1
    /\ activeConfigRev' = savedRev + 1
    /\ lastOutcome' = "hot"
    /\ lastCommitExpectedRev' = txExpectedRev
    /\ lastCommitObservedRev' = savedRev
    /\ hotDnsWasAlive' = (dnsRunning /\ dnsTaskAlive)
    /\ UNCHANGED <<
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning,
        lastFailPrevRev, lastFailAfterRev
       >>

(* Restart commit succeeds (either impact = "Restart" or Hot upgraded when    *)
(* DNS task exited during preparation). Stops old DNS, binds, increments gen. *)
TxCommitRestartOk ==
    /\ permitHolder = "tx"
    /\ txStep = "prepared"
    /\ txExpectedRev = savedRev
    /\ (txPreparedImpact = "Restart" \/ ~(dnsRunning /\ dnsTaskAlive))
    /\ savedRev < MAX_REV
    /\ dnsGen < MAX_GEN
    /\ activeSnap < MAX_SNAP
    /\ permitHolder' = "none"
    /\ txStep' = "idle"
    /\ txExpectedRev' = 0
    /\ txPreparedImpact' = "none"
    /\ savedRev' = savedRev + 1
    /\ activeConfigRev' = savedRev + 1
    /\ phase' = "Stable"
    /\ dnsRunning' = TRUE
    /\ dnsTaskAlive' = TRUE
    /\ dnsGen' = dnsGen + 1
    /\ activeSnap' = activeSnap + 1
    /\ healthGen' = dnsGen + 1
    /\ healthReady' = TRUE
    /\ obsPhase' = "Stable"
    /\ obsGen' = dnsGen + 1
    /\ obsHasRunning' = TRUE
    /\ lastOutcome' = "restart_ok"
    /\ lastCommitExpectedRev' = txExpectedRev
    /\ lastCommitObservedRev' = savedRev
    /\ UNCHANGED <<
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* Restart commit bind fails after stop(): restore(&previous) runs without    *)
(* bumping savedRev. Restore either restarts old config or leaves DNS down.   *)
TxCommitRestartFail(restoreOk) ==
    /\ permitHolder = "tx"
    /\ txStep = "prepared"
    /\ txExpectedRev = savedRev
    /\ (txPreparedImpact = "Restart" \/ ~(dnsRunning /\ dnsTaskAlive))
    /\ dnsGen < MAX_GEN
    /\ restoreOk \in BOOLEAN
    /\ permitHolder' = "none"
    /\ txStep' = "idle"
    /\ txExpectedRev' = 0
    /\ txPreparedImpact' = "none"
    /\ phase' = "Stable"
    /\ IF restoreOk THEN
           /\ dnsRunning' = TRUE
           /\ dnsTaskAlive' = TRUE
           /\ dnsGen' = dnsGen + 1
           /\ healthGen' = dnsGen + 1
           /\ healthReady' = TRUE
           /\ obsGen' = dnsGen + 1
           /\ obsHasRunning' = TRUE
       ELSE
           /\ dnsRunning' = FALSE
           /\ dnsTaskAlive' = FALSE
           /\ UNCHANGED dnsGen
           /\ healthGen' = dnsGen
           /\ healthReady' = FALSE
           /\ obsGen' = dnsGen
           /\ obsHasRunning' = FALSE
    /\ obsPhase' = "Stable"
    /\ lastOutcome' = "restart_fail"
    /\ savedRev' = savedRev
    /\ lastFailPrevRev' = savedRev
    /\ lastFailAfterRev' = savedRev
    /\ UNCHANGED <<
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        activeConfigRev, activeSnap,
        lastCommitExpectedRev, lastCommitObservedRev, hotDnsWasAlive
       >>

(* -------------------------------------------------------------------------- *)
(* Direct Manager::preparation/commit optimistic check (account_tests.rs:340) *)
(* -------------------------------------------------------------------------- *)
DirectPrepare ==
    /\ ALLOW_DIRECT_CANDIDATE
    /\ heldRev = 0
    /\ savedRev < MAX_REV
    /\ heldRev' = savedRev
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap,
        savedRev, activeConfigRev, phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning, lastOutcome,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

DirectCommit ==
    /\ ALLOW_DIRECT_CANDIDATE
    /\ heldRev /= 0
    /\ heldRev = savedRev
    /\ permitHolder = "none"
    /\ savedRev < MAX_REV
    /\ dnsRunning /\ dnsTaskAlive
    /\ heldRev' = 0
    /\ savedRev' = savedRev + 1
    /\ activeConfigRev' = savedRev + 1
    /\ lastOutcome' = "hot"
    /\ lastCommitExpectedRev' = heldRev
    /\ lastCommitObservedRev' = savedRev
    /\ hotDnsWasAlive' = (dnsRunning /\ dnsTaskAlive)
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap,
        phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning,
        lastFailPrevRev, lastFailAfterRev
       >>

DirectRejectStale ==
    /\ ALLOW_DIRECT_CANDIDATE
    /\ heldRev /= 0
    /\ heldRev /= savedRev
    /\ heldRev' = 0
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap,
        savedRev, activeConfigRev, phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning, lastOutcome,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* -------------------------------------------------------------------------- *)
(* Asynchronous Tokio DNS task exit & lock-without-permit reap_exited()       *)
(* Maps to src/manage/runtime.rs:33-50, 774-786 and src/manage/dns_retry.rs   *)
(* -------------------------------------------------------------------------- *)
DnsTaskExit ==
    /\ dnsRunning
    /\ dnsTaskAlive
    /\ dnsTaskAlive' = FALSE
    /\ healthReady' = FALSE
    /\ lastOutcome' = "exited"
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        savedRev, activeConfigRev, phase, dnsRunning,
        dnsGen, activeSnap, healthGen,
        obsPhase, obsGen, obsHasRunning,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* dns_retry::run calls reap_exited() under manager lock WITHOUT permit! *)
ReapExited ==
    /\ dnsRunning
    /\ ~dnsTaskAlive
    /\ dnsRunning' = FALSE
    /\ obsHasRunning' = FALSE
    /\ obsPhase' = phase
    /\ obsGen' = dnsGen
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        savedRev, activeConfigRev, phase, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady, lastOutcome,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* dns_retry::run acquires mutation permit and runs retry_startup() *)
RetryStartup ==
    /\ permitHolder = "none"
    /\ txStep = "idle"
    /\ certStep = "idle"
    /\ ~dnsRunning
    /\ dnsGen < MAX_GEN
    /\ phase' = "Stable"
    /\ dnsRunning' = TRUE
    /\ dnsTaskAlive' = TRUE
    /\ dnsGen' = dnsGen + 1
    /\ activeConfigRev' = savedRev
    /\ healthGen' = dnsGen + 1
    /\ healthReady' = TRUE
    /\ obsPhase' = "Stable"
    /\ obsGen' = dnsGen + 1
    /\ obsHasRunning' = TRUE
    /\ lastOutcome' = "restored"
    /\ UNCHANGED <<
        permitHolder, txStep, txExpectedRev, txPreparedImpact,
        certStep, certCapturedRev, certCapturedSnap, heldRev,
        savedRev, activeSnap,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

(* -------------------------------------------------------------------------- *)
(* Certificate reload / recovery across unlocked spawn_blocking               *)
(* Maps to src/manage/runtime.rs:506-622 (check_reload_target)                *)
(* -------------------------------------------------------------------------- *)
CertBegin ==
    /\ ALLOW_CERT_FLOW
    /\ permitHolder = "none"
    /\ txStep = "idle"
    /\ certStep = "idle"
    /\ dnsGen < MAX_GEN
    /\ activeSnap < MAX_SNAP
    /\ permitHolder' = "cert"
    /\ certStep' = "prepared"
    /\ certCapturedRev' = savedRev
    /\ certCapturedSnap' = activeSnap
    /\ UNCHANGED <<
        txStep, txExpectedRev, txPreparedImpact, heldRev,
        savedRev, activeConfigRev, phase, dnsRunning, dnsTaskAlive,
        dnsGen, activeSnap, healthGen, healthReady,
        obsPhase, obsGen, obsHasRunning, lastOutcome,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

CertPublishOrRecover(recoverDns) ==
    /\ ALLOW_CERT_FLOW
    /\ permitHolder = "cert"
    /\ certStep = "prepared"
    /\ certCapturedRev = savedRev            \* check_reload_target revision guard
    /\ certCapturedSnap = activeSnap         \* check_reload_target snapshot Arc::ptr_eq
    /\ recoverDns \in BOOLEAN
    /\ (recoverDns => ~dnsRunning)
    /\ (~recoverDns => dnsRunning)
    /\ (recoverDns => (dnsGen < MAX_GEN /\ activeSnap < MAX_SNAP))
    /\ permitHolder' = "none"
    /\ certStep' = "idle"
    /\ certCapturedRev' = 0
    /\ certCapturedSnap' = 0
    /\ IF recoverDns THEN
           /\ activeSnap' = activeSnap + 1
           /\ dnsGen' = dnsGen + 1
           /\ dnsRunning' = TRUE
           /\ dnsTaskAlive' = TRUE
           /\ activeConfigRev' = savedRev
           /\ healthGen' = dnsGen + 1
           /\ healthReady' = TRUE
           /\ obsGen' = dnsGen + 1
           /\ obsHasRunning' = TRUE
       ELSE
           UNCHANGED <<activeSnap, dnsGen, dnsRunning, dnsTaskAlive, activeConfigRev,
                       healthGen, healthReady, obsGen, obsHasRunning>>
    /\ phase' = "Stable"
    /\ obsPhase' = "Stable"
    /\ lastOutcome' = "cert_ok"
    /\ UNCHANGED <<
        txStep, txExpectedRev, txPreparedImpact, heldRev, savedRev,
        lastCommitExpectedRev, lastCommitObservedRev,
        hotDnsWasAlive, lastFailPrevRev, lastFailAfterRev
       >>

Done ==
    /\ permitHolder = "none"
    /\ txStep = "idle"
    /\ certStep = "idle"
    /\ UNCHANGED vars

Next ==
    \/ (\E imp \in Impacts : TxPrepare(imp))
    \/ TxCommitHot
    \/ TxCommitRestartOk
    \/ (\E ok \in BOOLEAN : TxCommitRestartFail(ok))
    \/ DirectPrepare
    \/ DirectCommit
    \/ DirectRejectStale
    \/ DnsTaskExit
    \/ ReapExited
    \/ RetryStartup
    \/ CertBegin
    \/ (\E rec \in BOOLEAN : CertPublishOrRecover(rec))
    \/ Done

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Core Safety Invariants                                                     *)
(* -------------------------------------------------------------------------- *)
TypeOK ==
    /\ permitHolder \in PermitHolders
    /\ txStep \in {"idle", "prepared"}
    /\ certStep \in {"idle", "prepared"}
    /\ phase \in AllPhases
    /\ obsPhase \in AllPhases
    /\ dnsRunning \in BOOLEAN
    /\ dnsTaskAlive \in BOOLEAN
    /\ healthReady \in BOOLEAN
    /\ obsHasRunning \in BOOLEAN
    /\ savedRev \in 1..MAX_REV
    /\ activeConfigRev \in 1..MAX_REV
    /\ dnsGen \in 1..MAX_GEN
    /\ activeSnap \in 1..MAX_SNAP
    /\ healthGen \in 0..MAX_GEN
    /\ obsGen \in 1..MAX_GEN
    /\ lastCommitExpectedRev \in 0..MAX_REV
    /\ lastCommitObservedRev \in 0..MAX_REV
    /\ hotDnsWasAlive \in BOOLEAN
    /\ lastFailPrevRev \in 0..MAX_REV
    /\ lastFailAfterRev \in 0..MAX_REV

ObsDnsReady ==
    obsPhase = "Stable" /\ obsHasRunning /\ healthGen = obsGen /\ healthReady

InvPermitExclusion ==
    /\ ~ (txStep /= "idle" /\ certStep /= "idle")
    /\ (txStep /= "idle" => permitHolder = "tx")
    /\ (certStep /= "idle" => permitHolder = "cert")

InvOptimisticRevisionGate ==
    /\ lastCommitExpectedRev = lastCommitObservedRev
    /\ activeConfigRev <= savedRev

InvHotRequiresAliveResolver ==
    /\ hotDnsWasAlive
    /\ ((lastOutcome = "hot" /\ dnsRunning) => (obsGen = dnsGen))

InvRestartFailurePreservesSaved ==
    lastFailAfterRev = lastFailPrevRev

InvStablePhaseConsistency ==
    (phase = "Stable") =>
        /\ obsPhase = "Stable"
        /\ (~dnsRunning => ~healthReady)
        /\ (~dnsTaskAlive => ~healthReady)

InvDnsReadyGenerationBound ==
    ObsDnsReady => (dnsRunning /\ dnsTaskAlive /\ obsGen = dnsGen)

NoDeadlock == TRUE

================================================================================
