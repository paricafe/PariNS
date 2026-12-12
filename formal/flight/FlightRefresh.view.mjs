export const title = "PariNS In-Flight Coalescing, Cancellation Handover, and Bounded Refresh";

export const colors = {
  idle: "blue",
  inflight: "purple",
  handover: "orange",
  refresh: "teal",
  draining: "yellow",
};

function hasWaitingOrLeaving(v) {
  for (const k of Object.keys(v.cState)) {
    if (v.cState[k] === "waiting" || v.cState[k] === "leaving_last") {
      return true;
    }
  }
  return false;
}

function anyLeavingLast(v) {
  for (const k of Object.keys(v.cState)) {
    if (v.cState[k] === "leaving_last") return true;
  }
  return false;
}

function anyRefresh(v) {
  for (const k of Object.keys(v.rState)) {
    if (v.rState[k] !== "none") return true;
  }
  return false;
}

function refreshShutdownDone(v) {
  return v.genRefreshShutdown["1"] === "done";
}

function refreshDraining(v) {
  return v.genRefreshShutdown["1"] === "draining";
}

export const group = (v) => {
  if (refreshDraining(v)) return "draining";
  if (anyRefresh(v)) return "refresh";
  if (anyLeavingLast(v)) return "handover";
  if (hasWaitingOrLeaving(v)) return "inflight";
  return "idle";
};

export const state = (v) => {
  if (refreshDraining(v)) return "Refresh draining active fills";
  if (anyRefresh(v)) return "Background fill refreshing";
  if (anyLeavingLast(v)) return "Last waiter leaving";
  if (hasWaitingOrLeaving(v)) return "Foreground callers waiting";
  if (refreshShutdownDone(v)) return "Refresh shut down";
  return "Idle";
};

export const step = (action, from, to) => {
  switch (action) {
    case "CallerJoin":
      return "caller joins or leads flight";
    case "CallerFinishNormal":
    case "CallerCancelNotLast":
      return "waiter finishes or leaves shared";
    case "CallerCancelBecomesLast":
      return "last waiter cancels";
    case "LastWaiterDropUnsent":
      return "drop unsent flight";
    case "LastWaiterHandoverBegin":
      if (anyRefresh(to)) return "hand over sent fill to refresh";
      return "refresh budget rejects fill";
    case "RefreshScheduleSpawn":
      if (!anyRefresh(to)) return "closed refresh drops fill";
      return "spawn background refresh";
    case "RefreshTaskFinish":
    case "RefreshTaskAbortedDrop":
      return "refresh completes or aborts";
    case "RefreshShutdownStart":
      return "start refresh shutdown";
    case "RefreshShutdownFinish":
      return "refresh drained";
    case "CallerPin":
    case "CallerJoinRejected":
    case "FlightMarkSent":
    case "FlightComplete":
    case "PrefetchBegin":
    case "RefreshWorkFactoryPanic":
    case "CacheInvalidate":
    case "ReplaceCache":
    case "TickAdvance":
    case "Done":
      return null;
    default:
      return null;
  }
};
