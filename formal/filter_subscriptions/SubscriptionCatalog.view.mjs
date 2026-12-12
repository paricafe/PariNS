export const title = "PariNS Subscription Catalog Durability and Dual-Version Authority";

export const colors = {
  idle: "blue",
  working: "purple",
  pinned: "teal",
  uncertain: "orange",
};

export const group = (v) => {
  if (v.uncertain) return "uncertain";
  if (v.workStep === "pinned") return "pinned";
  if (v.workStep === "staged") return "working";
  return "idle";
};

export const state = (v) => {
  if (v.uncertain) return "CommittedUncertain (awaiting reconcile)";
  if (v.workStep === "pinned") return "Worker pinned object";
  if (v.workStep === "staged") return "Worker download in progress";
  const hasPrev = Object.keys(v.catPrevious || {}).length > 0;
  const liveObjs = Object.keys(v.objectsOnDisk || {}).length;
  if (hasPrev) return "Previous root preserved";
  if (liveObjs > 0) return "Durable catalog with objects";
  return "Empty catalog";
};

export const step = (action, from, to) => {
  switch (action) {
    case "WorkerBegin":
      return "begin worker refresh";
    case "WorkerInstallAndPin":
      return "install object and pin";
    case "WorkerCommit":
      if (to.uncertain) return "commit catalog (sync uncertain)";
      return "commit catalog durably";
    case "WorkerPreRenameFail":
      return "worker abort or conflict";
    case "ReconcileSync":
      return "reconcile directory sync";
    case "PublishConfig":
      return "publish config roots";
    case "CollectGarbage":
      return "collect unreferenced objects";
    case "CrashReopen":
      return "reopen store from catalog";
    case "Done":
      return null;
    default:
      return null;
  }
};
