export const title = "PariNS Privileged Updater Protocol";

export const colors = {
  ready: "blue",
  staging: "purple",
  committing: "orange",
  recovery: "yellow",
  terminal: "teal",
  manual: "pink",
};

export const group = (v) => {
  if (v.jPhase === "manual_required") return "manual";
  if (v.jPhase === "awaiting_readiness" || v.jInstallPending !== "none") return "recovery";
  if (v.commitIntent || v.appPhase === "committing") return "committing";
  if (v.appPhase === "idle" && v.jPhase === "none" && v.jLastTerminal === "none") return "ready";
  if (v.appPhase === "finished" && !v.frozen) return "terminal";
  return "staging";
};

export const state = (v) => {
  if (v.jInstallPending === "reinstall_new") return "Reinstalling candidate";
  if (v.jPhase === "manual_required") return "Manual recovery required";
  if (v.jPhase === "awaiting_readiness") return "Rollback awaiting readiness";
  if (v.appPhase === "finished" && !v.frozen) {
    if (v.jLastTerminal === "succeeded") return "Completed new version";
    if (v.jLastTerminal === "rolled_back") return "Rolled back and thawed";
    return "Terminated and thawed";
  }
  if (v.commitIntent) {
    if (v.jPhase === "succeeded") return "Committed awaiting thaw";
    if (v.jPhase === "rolled_back") return "Rolled back awaiting thaw";
    if (v.jPhase === "failed" || v.jPhase === "aborted") return "Failed or aborted awaiting thaw";
    if (!v.sameInvocation) return "Commit interrupted awaiting reconcile";
    return "Commit intent persisted";
  }
  if (v.jPhase === "aborted" || v.jLastTerminal === "aborted" || v.jPhase === "failed" || v.jLastTerminal === "failed") {
    return "Failed or aborted awaiting thaw";
  }
  if (v.jPhase === "staged") return "Candidate staged";
  if (v.appPhase === "downloading" || v.appPhase === "accepted" || v.appPhase === "aborting") return "Preparing stage";
  return "Idle";
};

export const step = (action, from, to) => {
  switch (action) {
    case "AppAccept":
      return "operator requests update";
    case "AppSendStage":
      return null;
    case "RootHandleStage":
      return to.jPhase === "staged" ? "stage verified" : "stage rejected or failed";
    case "AppPersistCommitIntent":
      return "preflight ok, persist commit intent";
    case "AppSendCommit":
      return null;
    case "RootHandleCommit":
      if (to.jPhase === "succeeded") return "swap and readiness succeed";
      if (to.jPhase === "rolled_back") return "commit fails, rollback succeeds";
      if (to.jPhase === "manual_required") return "commit and rollback fail";
      if (to.jPhase === "awaiting_readiness") return "reboot mid-commit, restore old binary";
      return "commit precheck fails";
    case "AppAbortBeforeCommit":
    case "AppPostRestartAbortPrecommit":
      return null;
    case "RootHandleAbort":
      return "helper records abort fence";
    case "AppCrashRestart":
      return to.commitIntent ? "app restarts with commit intent" : null;
    case "AppHeartbeatVerifyRecovery":
      return null;
    case "RootHandleVerifyRecovery":
      return to.jPhase === "rolled_back" ? "restored binary passes readiness" : "restored binary fails readiness";
    case "AppReconcile":
      return "reconcile clears intent and thaws";
    case "ReinstallRegister":
      return "admin registers reinstall";
    case "ReinstallComplete":
      return "reinstall readiness clears manual gate";
    case "Done":
      return null;
    default:
      return null;
  }
};
