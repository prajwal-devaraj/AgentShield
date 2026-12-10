import { inspectPrivacy } from "./privacy.mjs";
import { createActionAuthorizer } from "./authorization.mjs";
import { createApprovalStore } from "./approval.mjs";

function normalizeDestination(value) {
  if (typeof value !== "string" || value.length > 2048) {
    throw new TypeError("Invalid destination");
  }

  const url = new URL(value);

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.href.includes("#")
  ) {
    throw new TypeError("Unsafe destination");
  }

  return url;
}

function deny(reason) {
  return {
    allowed: false,
    status: "DENY",
    reason
  };
}

export function createActionGateway({
  sessionId,
  callerId,
  rules = [],
  execute,
  approvalOptions = {}
}) {
  for (const value of [sessionId, callerId]) {
    if (
      typeof value !== "string" ||
      !value.trim() ||
      value.length > 128
    ) {
      throw new TypeError("Invalid trusted identity");
    }
  }

  if (!Array.isArray(rules) || typeof execute !== "function") {
    throw new TypeError("Invalid gateway configuration");
  }

  const routes = new Map();

  const policies = rules.map(rule => {
    const url = normalizeDestination(rule.destination);
    const key = JSON.stringify([url.origin, rule.action]);

    routes.set(key, url.href);

    return {
      origin: url.origin,
      action: rule.action,
      effect: rule.effect
    };
  });

  const authorize = createActionAuthorizer(policies);
  const approvals = createApprovalStore(approvalOptions);

  function inspect(request) {
    try {
      if (
        !request ||
        typeof request !== "object" ||
        Array.isArray(request)
      ) {
        throw new TypeError("Invalid request");
      }

      const { destination, action, payload } = request;
      const url = normalizeDestination(destination);

      if (
        typeof payload !== "string" ||
        payload.length > 65536 ||
        !payload.isWellFormed() ||
        new TextEncoder().encode(payload).byteLength > 65536
      ) {
        throw new TypeError("Invalid payload");
      }

      JSON.parse(payload);

      const scope = Object.freeze({
        sessionId,
        callerId,
        destination: url.href,
        action,
        payload
      });

      const verdict = authorize(scope);

      if (verdict.status === "DENY") {
        return { verdict };
      }

      const key = JSON.stringify([url.origin, action]);

      if (routes.get(key) !== url.href) {
        return {
          verdict: deny("DESTINATION_NOT_ALLOWED")
        };
      }

      const privacy = inspectPrivacy(scope.payload);

      if (!privacy.valid) {
        return {
          verdict: deny("PRIVACY_INSPECTION_FAILED")
        };
      }

      if (privacy.sensitive) {
        return {
          verdict: deny("SENSITIVE_DATA_BLOCKED")
        };
      }

      return { scope, verdict };
    } catch {
      return {
        verdict: deny("INVALID_REQUEST")
      };
    }
  }

  // Only the trusted approval interface may call this method.
  async function approve(request) {
    const { scope, verdict } = inspect(request);

    if (verdict.status !== "REVIEW") {
      throw new Error("Request is not eligible for approval");
    }

    return approvals.issue(scope);
  }

  async function dispatch(request, token) {
    const { scope, verdict } = inspect(request);

    if (verdict.status === "DENY") {
      return verdict;
    }

    if (verdict.status === "REVIEW") {
      if (token === undefined || token === null) {
        return verdict;
      }

      let approval;

      try {
        approval = await approvals.consume(token, scope);
      } catch {
        return deny("APPROVAL_VERIFICATION_FAILED");
      }

      if (!approval.allowed) {
        return deny(approval.reason);
      }
    }

    try {
      const result = await execute(scope);

      return {
        allowed: true,
        status: "EXECUTED",
        reason: "ACTION_EXECUTED",
        result
      };
    } catch {
      return {
        allowed: true,
        status: "FAILED",
        reason: "EXECUTION_FAILED"
      };
    }
  }

  return Object.freeze({
    dispatch,
    approve,
    revoke: approvals.revoke
  });
}
