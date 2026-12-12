export const title = "PariNS Cache Fencing and Budget Isolation";

export const colors = {
  clean: "blue",
  inflight: "purple",
  pinned: "orange",
  stale: "yellow",
};

export const group = (v) => {
  if (v.pin && v.pin.active) return "pinned";
  if (v.inflight && v.inflight.active && (v.inflight.gen !== v.activeGen || v.inflight.capEpoch !== v.epoch)) {
    return "stale";
  }
  if (v.inflight && v.inflight.active) return "inflight";
  return "clean";
};

export const state = (v) => {
  const occupied =
    Object.keys(v.lruPos || {}).length + Object.keys(v.lruNeg || {}).length;
  const pinned = v.pin && v.pin.active;
  const hasInflight = v.inflight && v.inflight.active;
  const staleInflight =
    hasInflight && (v.inflight.gen !== v.activeGen || v.inflight.capEpoch !== v.epoch);

  if (pinned && !v.pin.inLru) return "Reader holds evicted answer";
  if (pinned) return "Reader pinned";
  if (staleInflight) return "Stale miss in flight";
  if (hasInflight) return "Miss in flight";
  if (occupied > 0) return "Entries cached";
  return "Cache empty";
};

export const step = (action, from, to) => {
  switch (action) {
    case "StartLookupMiss":
      return "start upstream lookup";
    case "LookupPinReader":
      return "reader pins cached entry";
    case "ReaderDropPin":
      return "reader drops reference";
    case "AdmitInflight":
      if (from.inflight.gen !== from.activeGen || from.inflight.capEpoch !== from.epoch) {
        return "stale admission fenced";
      }
      return "upstream answer admitted";
    case "DirectAdmit":
      return "concurrent write fills partition";
    case "CaptureMgmtToken":
      return null;
    case "InvalidateGlobal":
      return "invalidate cache and bump epoch";
    case "ReplaceCacheInstance":
      return "replace cache generation";
    case "Done":
      return null;
    default:
      return null;
  }
};
