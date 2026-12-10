import { createActionGateway } from "./action-gateway.mjs";
import { createAuditLedger } from "./audit-ledger.mjs";

const approvalReasons = new Set([
  "INVALID_TOKEN",
  "INVALID_SCOPE",
  "UNKNOWN_TOKEN",
  "APPROVAL_EXPIRED",
  "SCOPE_MISMATCH",
  "APPROVAL_VERIFICATION_FAILED"
]);

function classifyDecision(result) {
  if (result.status === "EXECUTED") {
    return "ACTION_EXECUTED";
  }

  if (result.status === "FAILED") {
    return "ACTION_FAILED";
  }

  if (result.status === "REVIEW") {
    return "APPROVAL_REQUIRED";
  }

  if (
    result.reason === "SENSITIVE_DATA_BLOCKED" ||
    result.reason === "PRIVACY_INSPECTION_FAILED"
  ) {
    return "PRIVACY_BLOCKED";
  }

  if (approvalReasons.has(result.reason)) {
    return "APPROVAL_REJECTED";
  }

  return "ACTION_BLOCKED";
}

export function createAuditedGateway({
  auditOptions = {},
  ...gatewayOptions
}) {
  const gateway = createActionGateway(gatewayOptions);
  const ledger = createAuditLedger(auditOptions);

  async function record(event) {
    try {
      await ledger.append(event);
      return true;
    } catch {
      return false;
    }
  }

  function snapshotRequest(request) {
    try {
      if (!request || typeof request !== "object" ||
          Array.isArray(request)) {
        return null;
      }

      const { destination, action, payload } = request;

      return Object.freeze({
        destination,
        action,
        payload
      });
    } catch {
      return null;
    }
  }

  async function dispatch(request, token) {
    request = snapshotRequest(request);
    if (!(await record("ACTION_REQUESTED"))) {
      return {
        allowed: false,
        status: "DENY",
        reason: "AUDIT_UNAVAILABLE",
        auditRecorded: false
      };
    }

    const result = await gateway.dispatch(request, token);

    const auditRecorded = await record(
      classifyDecision(result)
    );

    return {
      ...result,
      auditRecorded
    };
  }

  async function approve(request) {
    request = snapshotRequest(request);
    if (!(await record("APPROVAL_REQUESTED"))) {
      throw new Error("Audit unavailable");
    }

    let token;

    try {
      token = await gateway.approve(request);
    } catch {
      await record("APPROVAL_REJECTED");
      throw new Error("Approval rejected");
    }

    if (!(await record("APPROVAL_ISSUED"))) {
      gateway.revoke(token);
      throw new Error("Approval audit failed");
    }

    return token;
  }

  async function revoke(token) {
    const revoked = gateway.revoke(token);

    const auditRecorded = await record(
      revoked
        ? "APPROVAL_REVOKED"
        : "APPROVAL_REJECTED"
    );

    return {
      revoked,
      auditRecorded
    };
  }

  return Object.freeze({
    agent: Object.freeze({
      dispatch
    }),
    control: Object.freeze({
      approve,
      revoke
    }),
    audit: Object.freeze({
      snapshot: ledger.snapshot,
      checkpoint: ledger.checkpoint,
      exportJSON: ledger.exportJSON
    })
  });
}
