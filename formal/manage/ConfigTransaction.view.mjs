export const title = "PariNS Config Transaction and Generation Lifecycle";

export const colors = {
  stable: "blue",
  preparing: "purple",
  degraded: "orange",
  reloading: "yellow",
};

export const group = (v) => {
  if (v.certStep !== "idle") return "reloading";
  if (v.txStep !== "idle") return "preparing";
  if (!v.dnsRunning || !v.dnsTaskAlive) return "degraded";
  return "stable";
};

export const state = (v) => {
  if (v.certStep !== "idle") return "Cert reload preparing";
  if (v.txStep !== "idle" && (!v.dnsRunning || !v.dnsTaskAlive)) {
    return "Tx prepared (DNS exited)";
  }
  if (v.txStep !== "idle") return "Tx prepared";
  if (!v.dnsRunning) return "DNS stopped (awaiting retry)";
  if (!v.dnsTaskAlive) return "DNS task exited (unreaped)";
  return "Stable DNS running";
};

export const step = (action, from, to) => {
  switch (action) {
    case "TxPrepare":
      return "prepare config change";
    case "TxCommitHot":
      return "hot-apply commit";
    case "TxCommitRestartOk":
      if (!from.dnsRunning || !from.dnsTaskAlive) {
        return "upgrade hot tx to restart";
      }
      return "restart commit succeeded";
    case "TxCommitRestartFail":
      return "restart failed -> restore";
    case "DnsTaskExit":
      return "DNS task exits";
    case "ReapExited":
      return "reap exited task";
    case "RetryStartup":
      return "retry DNS startup";
    case "CertBegin":
      return "begin cert reload";
    case "CertPublishOrRecover":
      return "commit or recover certs";
    case "DirectPrepare":
    case "DirectCommit":
    case "DirectRejectStale":
    case "Done":
      return null;
    default:
      return null;
  }
};
