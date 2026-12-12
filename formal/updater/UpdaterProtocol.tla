---- MODULE UpdaterProtocol ----
\* Formal TLA+ specification of the PariNS privileged updater and app coordinator protocol.
\* Synced to commit: fde41cc7af6af2b4e909fcb5f168a403bd6f1f51
\*
\* Source mapping:
\*   Root executor state machine & recovery:
\*     - src/update/executor/mod.rs (Executor::{register, install_restore, complete_installation, run, handle, abort, reject_stage, stage_gate, begin_stage, stage, commit, rollback, recover_journal}, terminal_fence, matching)
\*     - src/update/executor/journal.rs (Journal::{load, status, finish, installation, supersede_manual_recovery, commit})
\*     - src/update/ipc.rs (Request, Phase, PublicStatus::terminal_for)
\*   Unprivileged app coordinator & reconciliation:
\*     - src/manage/updates.rs (Coordinator::{open, skip_restore, view})
\*     - src/manage/updates/operation.rs (Coordinator::accept, abort_before_commit, run_loop, reconcile, heartbeat, stage_and_commit)
\*     - src/manage/updates/state.rs (AppState, validate)

EXTENDS Naturals

CONSTANTS
    ENABLE_REBOOT_CRASH,  \* BOOLEAN: model crash during commit -> boot-recover -> VerifyRecovery
    ENABLE_REINSTALL,     \* BOOLEAN: model register + install-verify + supersede_manual_recovery
    ALLOW_STRESS_PATHS    \* BOOLEAN: model extra crash windows, late inbox replays, and install-restore path

VARIABLES
    liveBin,          \* {"old", "new"}: on-disk /opt/parins-managed/parins binary
    runningBin,       \* {"old", "new", "stopped"}: live systemd unit binary
    installed,        \* {"old", "new"}: journal.installed.sha256
    jPhase,           \* {"none","accepted","downloading","staged","committing","stopping","starting","validating","rolling_back","awaiting_readiness","succeeded","rolled_back","failed","aborted","manual_required"}
    jLastTerminal,    \* {"none","succeeded","rolled_back","failed","aborted","manual_required"}
    jRollbackStarted, \* BOOLEAN: op.rollback_started
    jPendingLaunch,   \* {"none","new_skip_false","old_skip_true"}
    jInstallPending,  \* {"none","reinstall_new"}
    inbox,            \* {"empty","stage","commit","abort","verify_recovery"}: single-slot update-request.json
    appPhase,         \* {"idle","accepted","downloading","staged","preflight","committing","aborting","finished"}
    commitIntent,     \* BOOLEAN: update-state.json commit_intent
    frozen,           \* BOOLEAN: Coordinator.frozen
    sameInvocation    \* BOOLEAN: Coordinator.invocation == op.invocation_id

vars == <<
    liveBin, runningBin, installed,
    jPhase, jLastTerminal, jRollbackStarted, jPendingLaunch, jInstallPending,
    inbox, appPhase, commitIntent, frozen, sameInvocation
>>

TerminalPhases == {"succeeded", "rolled_back", "failed", "aborted", "manual_required"}
PrecommitPhases == {"accepted", "downloading", "staged"}
InProgressCommitPhases == {"committing", "stopping", "starting", "validating"}

TerminalFenceHit ==
    \/ jPhase \in TerminalPhases
    \/ jLastTerminal \in TerminalPhases

SkipCacheRestore ==
    IF jPendingLaunch = "old_skip_true" THEN TRUE
    ELSE IF jPendingLaunch = "new_skip_false" THEN FALSE
    ELSE commitIntent

TypeOK ==
    /\ liveBin \in {"old", "new"}
    /\ runningBin \in {"old", "new", "stopped"}
    /\ installed \in {"old", "new"}
    /\ jPhase \in {
           "none", "accepted", "downloading", "staged",
           "committing", "stopping", "starting", "validating",
           "rolling_back", "awaiting_readiness",
           "succeeded", "rolled_back", "failed", "aborted", "manual_required"
       }
    /\ jLastTerminal \in {"none", "succeeded", "rolled_back", "failed", "aborted", "manual_required"}
    /\ jRollbackStarted \in BOOLEAN
    /\ jPendingLaunch \in {"none", "new_skip_false", "old_skip_true"}
    /\ jInstallPending \in {"none", "reinstall_new", "restore_old"}
    /\ inbox \in {"empty", "stage", "commit", "abort", "verify_recovery"}
    /\ appPhase \in {"idle", "accepted", "downloading", "staged", "preflight", "committing", "aborting", "finished"}
    /\ commitIntent \in BOOLEAN
    /\ frozen \in BOOLEAN
    /\ sameInvocation \in BOOLEAN

Init ==
    /\ liveBin = "old"
    /\ runningBin = "old"
    /\ installed = "old"
    /\ jPhase = "none"
    /\ jLastTerminal = "none"
    /\ jRollbackStarted = FALSE
    /\ jPendingLaunch = "none"
    /\ jInstallPending = "none"
    /\ inbox = "empty"
    /\ appPhase = "idle"
    /\ commitIntent = FALSE
    /\ frozen = FALSE
    /\ sameInvocation = TRUE

\* ---------------------------------------------------------------------------
\* Unprivileged coordinator actions (src/manage/updates/operation.rs)
\* ---------------------------------------------------------------------------

\* Coordinator::accept (operation.rs:33-108)
AppAccept ==
    /\ appPhase = "idle"
    /\ ~frozen
    /\ ~commitIntent
    /\ jPhase = "none"
    /\ jInstallPending = "none"
    /\ appPhase' = "accepted"
    /\ sameInvocation' = TRUE
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, inbox, commitIntent, frozen
       >>

\* stage_and_commit writes Request::Stage to inbox and enters downloading (operation.rs:482-497)
AppSendStage ==
    /\ appPhase = "accepted"
    /\ sameInvocation
    /\ ~frozen
    /\ inbox = "empty"
    /\ inbox' = "stage"
    /\ appPhase' = "downloading"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, commitIntent, frozen, sameInvocation
       >>

\* stage_and_commit observes Phase::Staged -> preflight -> Ready -> persists commit_intent & freezes (operation.rs:505-607)
AppPersistCommitIntent ==
    /\ appPhase = "downloading"
    /\ sameInvocation
    /\ ~frozen
    /\ jPhase = "staged"
    /\ jPendingLaunch = "none"
    /\ jInstallPending = "none"
    /\ commitIntent' = TRUE
    /\ appPhase' = "committing"
    /\ frozen' = TRUE
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, inbox, sameInvocation
       >>

\* stage_and_commit sends Request::Commit after persisting commit_intent (operation.rs:608-619)
AppSendCommit ==
    /\ appPhase = "committing"
    /\ commitIntent
    /\ sameInvocation
    /\ inbox = "empty"
    /\ inbox' = "commit"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
       >>

\* abort_before_commit on preflight failure or shutdown while pre-commit (operation.rs:148-151, 467-469)
AppAbortBeforeCommit ==
    /\ appPhase \in {"accepted", "downloading"}
    /\ ~commitIntent
    /\ inbox = "empty"
    /\ appPhase' = "aborting"
    /\ inbox' = "abort"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, commitIntent, frozen, sameInvocation
       >>

\* App restarts before commit_intent or right after persisting commit_intent before/after sending Request::Commit (updates.rs:137-198)
AppCrashRestart ==
    /\ appPhase \in (IF ALLOW_STRESS_PATHS THEN {"accepted", "downloading", "committing", "aborting"} ELSE {"downloading", "committing"})
    /\ (sameInvocation \/ ALLOW_STRESS_PATHS)
    /\ runningBin' = installed
    /\ sameInvocation' = FALSE
    /\ frozen' = (
           \/ commitIntent
           \/ jPendingLaunch # "none"
           \/ jPhase = "manual_required"
           \/ (jPhase # "none" /\ jPhase \notin PrecommitPhases /\ jPhase \notin TerminalPhases)
       )
    /\ UNCHANGED <<
           liveBin, installed, jPhase, jLastTerminal, jRollbackStarted,
           jPendingLaunch, jInstallPending, inbox, appPhase, commitIntent
       >>

\* run_loop sends Abort when restarted while root is still precommit (including after commit_intent if Request::Commit was never sent) (operation.rs:252-266)
AppPostRestartAbortPrecommit ==
    /\ ~sameInvocation
    /\ appPhase \in {"downloading", "committing", "aborting"}
    /\ jPhase \in PrecommitPhases
    /\ jPendingLaunch = "none"
    /\ jInstallPending = "none"
    /\ inbox = "empty"
    /\ appPhase' = "aborting"
    /\ inbox' = "abort"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal,
           jRollbackStarted, jPendingLaunch, jInstallPending, commitIntent, frozen, sameInvocation
       >>

\* heartbeat writes health receipt and sends Request::VerifyRecovery when AwaitingReadiness (operation.rs:434-457)
AppHeartbeatVerifyRecovery ==
    /\ jPendingLaunch = "old_skip_true"
    /\ jPhase = "awaiting_readiness"
    /\ jInstallPending = "none"
    /\ runningBin = "old"
    /\ inbox = "empty"
    /\ inbox' = "verify_recovery"
    /\ frozen' = TRUE
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal, jRollbackStarted,
           jPendingLaunch, jInstallPending, appPhase, commitIntent, sameInvocation
       >>

\* reconcile clears commit_intent and thaws ONLY on matching non-manual terminal fence or clean interrupted restart (operation.rs:289-381)
AppReconcile ==
    /\ jPhase # "manual_required"
    /\ jPendingLaunch = "none"
    /\ jInstallPending = "none"
    /\ runningBin = installed
    /\ \/ /\ appPhase \notin {"idle", "finished"}
          /\ jLastTerminal \in (TerminalPhases \ {"manual_required"})
          /\ appPhase' = "finished"
          /\ commitIntent' = FALSE
          /\ frozen' = FALSE
          /\ UNCHANGED <<
                 liveBin, runningBin, installed, jPhase, jLastTerminal,
                 jRollbackStarted, jPendingLaunch, jInstallPending, inbox, sameInvocation
             >>
       \/ /\ appPhase \notin {"idle", "finished"}
          /\ ~sameInvocation
          /\ jPhase = "none"
          /\ jLastTerminal = "none"
          /\ ~commitIntent
          /\ appPhase' = "finished"
          /\ frozen' = FALSE
          /\ UNCHANGED <<
                 liveBin, runningBin, installed, jPhase, jLastTerminal,
                 jRollbackStarted, jPendingLaunch, jInstallPending, inbox, commitIntent, sameInvocation
             >>

\* ---------------------------------------------------------------------------
\* Root updater actions (src/update/executor/mod.rs & journal.rs)
\* Every handle_* consumes inbox atomically (executor/mod.rs:347-349).
\* ---------------------------------------------------------------------------

\* Executor::stage (mod.rs:503-706)
RootHandleStage ==
    /\ inbox = "stage"
    /\ IF TerminalFenceHit \/ jInstallPending # "none" \/ jPhase # "none" THEN
          \* terminal_fence / stage_gate rejects without overwriting installed or active op
          /\ inbox' = "empty"
          /\ UNCHANGED <<
                 liveBin, runningBin, installed, jPhase, jLastTerminal,
                 jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
             >>
       ELSE
          \/ \* Stage succeeds -> Staged
             /\ sameInvocation
             /\ liveBin = installed
             /\ jPhase' = "staged"
             /\ inbox' = "empty"
             /\ UNCHANGED <<
                    liveBin, runningBin, installed, jLastTerminal, jRollbackStarted,
                    jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                >>
          \/ \* Stage precheck or download/ELF check fails -> Failed terminal fence
             /\ jPhase' = "failed"
             /\ jLastTerminal' = "failed"
             /\ inbox' = "empty"
             /\ UNCHANGED <<
                    liveBin, runningBin, installed, jRollbackStarted, jPendingLaunch,
                    jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                >>

\* Executor::abort (mod.rs:456-482)
RootHandleAbort ==
    /\ inbox = "abort"
    /\ inbox' = "empty"
    /\ IF TerminalFenceHit THEN
          UNCHANGED <<
              liveBin, runningBin, installed, jPhase, jLastTerminal,
              jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
          >>
       ELSE IF jPhase = "none" THEN
          \* Pre-begin abort records terminal fence in last_operation (mod.rs:460-476)
          /\ jLastTerminal' = "aborted"
          /\ UNCHANGED <<
                 liveBin, runningBin, installed, jPhase, jRollbackStarted,
                 jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
             >>
       ELSE IF jPhase \in PrecommitPhases THEN
          /\ jPhase' = "aborted"
          /\ jLastTerminal' = "aborted"
          /\ UNCHANGED <<
                 liveBin, runningBin, installed, jRollbackStarted, jPendingLaunch,
                 jInstallPending, appPhase, commitIntent, frozen, sameInvocation
             >>
       ELSE
          \* Post-commit abort is ignored by precommit() fence (mod.rs:478)
          UNCHANGED <<
              liveBin, runningBin, installed, jPhase, jLastTerminal,
              jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
          >>

\* Executor::commit + rollback outcomes (mod.rs:376-405, 754-899)
RootHandleCommit ==
    /\ inbox = "commit"
    /\ inbox' = "empty"
    /\ IF TerminalFenceHit THEN
          UNCHANGED <<
              liveBin, runningBin, installed, jPhase, jLastTerminal,
              jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
          >>
       ELSE
          /\ jPhase = "staged"
          /\ jInstallPending = "none"
          /\ \/ \* Pre-swap check fails (e.g. expired plan or config_changed) -> Failed
                /\ jPhase' = "failed"
                /\ jLastTerminal' = "failed"
                /\ UNCHANGED <<
                       liveBin, runningBin, installed, jRollbackStarted, jPendingLaunch,
                       jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                   >>
             \/ \* Candidate swap + readiness passes -> Journal::commit (Succeeded)
                /\ sameInvocation
                /\ liveBin = "old"
                /\ liveBin' = "new"
                /\ runningBin' = "new"
                /\ installed' = "new"
                /\ jPhase' = "succeeded"
                /\ jLastTerminal' = "succeeded"
                /\ jPendingLaunch' = "none"
                /\ UNCHANGED <<
                       jRollbackStarted, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                   >>
             \/ \* Readiness fails after swap -> immediate rollback succeeds -> RolledBack
                /\ sameInvocation
                /\ liveBin = "old"
                /\ liveBin' = "old"
                /\ runningBin' = "old"
                /\ jPhase' = "rolled_back"
                /\ jLastTerminal' = "rolled_back"
                /\ jRollbackStarted' = TRUE
                /\ jPendingLaunch' = "none"
                /\ UNCHANGED <<
                       installed, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                   >>
             \/ \* Rollback also fails readiness -> ManualRequired
                /\ sameInvocation
                /\ liveBin = "old"
                /\ liveBin' = "old"
                /\ runningBin' = "stopped"
                /\ jPhase' = "manual_required"
                /\ jLastTerminal' = "manual_required"
                /\ jRollbackStarted' = TRUE
                /\ jPendingLaunch' = "none"
                /\ UNCHANGED <<
                       installed, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
                   >>
             \/ \* Power-loss / crash mid-commit after binary swap -> recover_journal(boot=TRUE) (mod.rs:904-975)
                /\ ENABLE_REBOOT_CRASH
                /\ sameInvocation
                /\ liveBin = "old"
                /\ liveBin' = "old"       \* rollback(boot=TRUE) restores old binary
                /\ runningBin' = "old"    \* restarted old service awaiting VerifyRecovery
                /\ jPhase' = "awaiting_readiness"
                /\ jPendingLaunch' = "old_skip_true"
                /\ sameInvocation' = FALSE
                /\ frozen' = TRUE
                /\ UNCHANGED <<
                       installed, jLastTerminal, jRollbackStarted, jInstallPending, appPhase, commitIntent
                   >>

\* Executor::VerifyRecovery after boot-recover (mod.rs:407-432)
RootHandleVerifyRecovery ==
    /\ inbox = "verify_recovery"
    /\ inbox' = "empty"
    /\ IF TerminalFenceHit THEN
          UNCHANGED <<
              liveBin, runningBin, installed, jPhase, jLastTerminal,
              jRollbackStarted, jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
          >>
       ELSE
          /\ jPhase = "awaiting_readiness"
          /\ jInstallPending = "none"
          /\ \/ \* Restored binary passes 10s readiness -> RolledBack
                /\ jPhase' = "rolled_back"
                /\ jLastTerminal' = "rolled_back"
                /\ jRollbackStarted' = TRUE
                /\ jPendingLaunch' = "none"
                /\ UNCHANGED <<
                       liveBin, runningBin, installed, jInstallPending, appPhase,
                       commitIntent, frozen, sameInvocation
                   >>
             \/ \* Restored binary fails readiness -> ManualRequired
                /\ jPhase' = "manual_required"
                /\ jLastTerminal' = "manual_required"
                /\ jRollbackStarted' = TRUE
                /\ jPendingLaunch' = "none"
                /\ UNCHANGED <<
                       liveBin, runningBin, installed, jInstallPending, appPhase,
                       commitIntent, frozen, sameInvocation
                   >>

\* Full manual reinstall via `parins-updater register` + `install-verify` (mod.rs:191-249, 322-341)
ReinstallRegister ==
    /\ ENABLE_REINSTALL
    /\ jPhase = "manual_required"
    /\ jInstallPending = "none"
    /\ inbox = "empty"
    /\ liveBin' = "new"
    /\ runningBin' = "new"
    /\ installed' = "new"
    /\ jInstallPending' = "reinstall_new"
    /\ jPendingLaunch' = "new_skip_false"
    /\ sameInvocation' = FALSE
    /\ frozen' = TRUE
    /\ UNCHANGED <<
           jPhase, jLastTerminal, jRollbackStarted, inbox, appPhase, commitIntent
       >>

ReinstallComplete ==
    /\ ENABLE_REINSTALL
    /\ jInstallPending = "reinstall_new"
    /\ jPhase = "manual_required"
    /\ jPhase' = "failed"
    /\ jLastTerminal' = "failed"
    /\ jInstallPending' = "none"
    /\ jPendingLaunch' = "none"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jRollbackStarted, inbox,
           appPhase, commitIntent, frozen, sameInvocation
       >>

\* Stress paths: install-restore keeps ManualRequired open (journal.rs:163-175), plus late inbox replay against terminal_fence
InstallRestoreKeepManual ==
    /\ ALLOW_STRESS_PATHS
    /\ jPhase = "manual_required"
    /\ jInstallPending = "none"
    /\ inbox = "empty"
    /\ liveBin' = installed
    /\ runningBin' = installed
    /\ jInstallPending' = "restore_old"
    /\ jPendingLaunch' = "old_skip_true"
    /\ frozen' = TRUE
    /\ sameInvocation' = FALSE
    /\ UNCHANGED <<jPhase, jLastTerminal, jRollbackStarted, inbox, appPhase, commitIntent, installed>>

InstallRestoreFinish ==
    /\ ALLOW_STRESS_PATHS
    /\ jInstallPending = "restore_old"
    /\ jPhase = "manual_required"
    /\ jInstallPending' = "none"
    /\ jPendingLaunch' = "none"
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal, jRollbackStarted,
           inbox, appPhase, commitIntent, frozen, sameInvocation
       >>

StressReplayTerminalMessage ==
    /\ ALLOW_STRESS_PATHS
    /\ jLastTerminal \in TerminalPhases
    /\ inbox = "empty"
    /\ \E kind \in {"stage", "commit", "abort", "verify_recovery"} :
        inbox' = kind
    /\ UNCHANGED <<
           liveBin, runningBin, installed, jPhase, jLastTerminal, jRollbackStarted,
           jPendingLaunch, jInstallPending, appPhase, commitIntent, frozen, sameInvocation
       >>

\* Terminal stuttering step (prevents false deadlock on legitimate terminal states)
Done ==
    /\ appPhase = "finished" \/ jPhase = "manual_required"
    /\ inbox = "empty"
    /\ UNCHANGED vars

Next ==
    \/ AppAccept
    \/ AppSendStage
    \/ AppPersistCommitIntent
    \/ AppSendCommit
    \/ AppAbortBeforeCommit
    \/ AppCrashRestart
    \/ AppPostRestartAbortPrecommit
    \/ AppHeartbeatVerifyRecovery
    \/ AppReconcile
    \/ RootHandleStage
    \/ RootHandleAbort
    \/ RootHandleCommit
    \/ RootHandleVerifyRecovery
    \/ ReinstallRegister
    \/ ReinstallComplete
    \/ InstallRestoreKeepManual
    \/ InstallRestoreFinish
    \/ StressReplayTerminalMessage
    \/ Done

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Core Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Whenever no commit/install launch is pending and no manual intervention is required, journal.installed matches on-disk liveBin.
InvInstalledMatchesLiveWhenIdle ==
    (jPendingLaunch = "none" /\ jPhase # "manual_required") => (installed = liveBin)

\* 2. Coordinator never thaws while commitIntent is unresolved or runningBin does not match journal.installed.
InvNoThawWithUnresolvedCommitOrMismatch ==
    (~frozen /\ appPhase # "idle") => (~commitIntent /\ runningBin = installed /\ jPendingLaunch = "none")

\* 3. ManualRequired permanently blocks thawing until a non-restore reinstall completes and supersedes it.
InvManualRecoveryGate ==
    (jPhase = "manual_required" \/ jLastTerminal = "manual_required") => frozen

\* 4. Once a terminal fence is reached, it can never return to non-terminal or overwrite Succeeded/RolledBack/Aborted/ManualRequired (except ManualRequired -> Failed via full reinstall).
InvTerminalFenceNoResurrection ==
    (jLastTerminal \in TerminalPhases) =>
        /\ jPhase \in (TerminalPhases \cup {"none"})
        /\ (jLastTerminal = "manual_required" => jPhase \in {"manual_required", "failed"})
        /\ (jLastTerminal \in {"succeeded", "rolled_back", "aborted"} => jPhase \in {jLastTerminal, "none"})

\* 5. Once app finishes reconciling, commit_intent must be cleared; while commitIntent is set, app stays in committing or post-restart aborting until terminal reconcile clears it.
InvCommitIntentMatchesAppOperation ==
    (commitIntent => appPhase \in {"committing", "aborting"})

\* 6. Any rollback pending launch ("old_skip_true") must skip clean cache restore (skip_cache_restore = TRUE).
InvRollbackSkipsCacheRestore ==
    (jPendingLaunch = "old_skip_true" \/ jPhase = "awaiting_readiness") => SkipCacheRestore

====
