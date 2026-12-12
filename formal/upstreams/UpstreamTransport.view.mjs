export const title = "PariNS Upstream Transport Backoff, NotSent Fallback, and Slot Conservation";

export const colors = {
  idle: "blue",
  h3: "purple",
  h2: "teal",
  cooldown: "orange",
  terminal: "yellow",
};

function hasState(v, target) {
  for (const k of Object.keys(v.reqState)) {
    if (v.reqState[k] === target) return true;
  }
  return false;
}

function anyAddr2(v) {
  for (const k of Object.keys(v.reqAddr)) {
    if (v.reqAddr[k] > 1) return true;
  }
  return false;
}

export const group = (v) => {
  if (hasState(v, "h3_pre_send") || hasState(v, "h3_sent")) return "h3";
  if (hasState(v, "h2_ready") || hasState(v, "h2_permit") || hasState(v, "h2_pre_send") || hasState(v, "h2_sent") || hasState(v, "h2_releasing_permit")) {
    return "h2";
  }
  if (hasState(v, "done_ok") || hasState(v, "done_err")) return "terminal";
  if (v.cooldownActive) return "cooldown";
  return "idle";
};

export const state = (v) => {
  if (hasState(v, "h3_sent")) return "H3 request sent";
  if (hasState(v, "h3_pre_send")) return "H3 connection ready";
  if (hasState(v, "h2_sent")) return "H2 fallback sent";
  if (hasState(v, "h2_pre_send") || hasState(v, "h2_permit") || hasState(v, "h2_releasing_permit")) {
    return "H2 slot acquired";
  }
  if (hasState(v, "h2_ready")) return "H2 fallback ready";
  if (hasState(v, "done_ok")) return "Completed";
  if (hasState(v, "done_err")) return "Failed after send";
  if (v.cooldownActive) return "H3 cooling down";
  if (anyAddr2(v)) return "Next bootstrap address";
  return "Ready";
};

export const step = (action, from, to) => {
  switch (action) {
    case "ReqH3AcquireConn":
      return "acquire or open H3";
    case "ReqH3ConnectFail":
    case "ReqH3PreSendFail":
      return "H3 fails before send";
    case "ReqH3SkipCooldown":
      return "skip H3 during cooldown";
    case "ReqH3SendHeaders":
      return "send H3 headers";
    case "ReqH3Finish":
      if (hasState(to, "done_ok")) return "H3 answered";
      return "H3 fails after send";
    case "ReqH2AcquirePermit":
      return "acquire H2 slot";
    case "ReqH2PreSendFail":
      if (anyAddr2(to) && !anyAddr2(from)) return "H2 unsent -> next address";
      return "H2 fails before send";
    case "ReqH2Send":
      return "send H2 request";
    case "ReqH2Finish":
      if (hasState(to, "done_ok")) return "H2 answered";
      return "H2 fails after send";
    case "CooldownExpire":
      return "cooldown expires";
    case "ReqH3SkipRefused":
    case "ReqH2ClaimSlot":
    case "ReqH2ReleasePermit":
    case "ReqReset":
    case "Done":
      return null;
    default:
      return null;
  }
};
