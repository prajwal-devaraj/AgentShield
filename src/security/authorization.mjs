import { evaluatePeer } from "./peer-policy.mjs";

function isRecord(value) {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value);
}

function isActionName(value) {
  return typeof value === "string" &&
    /^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$/.test(value);
}

function decision(status, reason) {
  return {
    allowed: status === "ALLOW",
    status,
    reason
  };
}

export function createActionAuthorizer(rules = []) {
  if (!Array.isArray(rules)) {
    throw new TypeError("Expected authorization rules");
  }

  const permissions = new Map();
  const origins = new Set();

  for (const rule of rules) {
    if (
      !isRecord(rule) ||
      typeof rule.origin !== "string" ||
      !isActionName(rule.action) ||
      !["read", "write"].includes(rule.effect)
    ) {
      throw new TypeError("Invalid authorization rule");
    }

    const peer = evaluatePeer(rule.origin, [rule.origin]);

    if (!peer.allowed || peer.origin !== rule.origin) {
      throw new TypeError("Invalid policy origin");
    }

    const key = JSON.stringify([
      rule.origin,
      rule.action
    ]);

    if (permissions.has(key)) {
      throw new TypeError("Duplicate authorization rule");
    }

    permissions.set(key, rule.effect);
    origins.add(rule.origin);
  }

  const allowedOrigins = [...origins];

  return function authorize(request) {
    if (
      !isRecord(request) ||
      typeof request.destination !== "string" ||
      !isActionName(request.action)
    ) {
      return decision("DENY", "INVALID_REQUEST");
    }

    const peer = evaluatePeer(
      request.destination,
      allowedOrigins
    );

    if (!peer.allowed) {
      return decision("DENY", peer.reason);
    }

    const key = JSON.stringify([
      peer.origin,
      request.action
    ]);

    if (!permissions.has(key)) {
      return decision("DENY", "ACTION_NOT_ALLOWED");
    }

    if (permissions.get(key) === "write") {
      return decision("REVIEW", "APPROVAL_REQUIRED");
    }

    return decision("ALLOW", "READ_ACTION_ALLOWED");
  };
}
