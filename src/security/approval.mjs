import { sha256 } from "./integrity.mjs";

function validText(value, max = 128) {
  return typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= max;
}

async function bindRequest(request) {
  if (!request || typeof request !== "object") {
    throw new TypeError("Invalid approval request");
  }

  const {
    sessionId,
    callerId,
    destination,
    action,
    payload
  } = request;

  if (
    !validText(sessionId) ||
    !validText(callerId) ||
    !validText(destination, 2048) ||
    !validText(action) ||
    typeof payload !== "string" ||
    payload.length > 65536
  ) {
    throw new TypeError("Invalid approval scope");
  }

  const url = new URL(destination);

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.href.includes("#")
  ) {
    throw new TypeError("Invalid approval destination");
  }

  const bytes = new TextEncoder().encode(payload);

  if (bytes.byteLength > 65536) {
    throw new TypeError("Approval payload too large");
  }

  return JSON.stringify([
    sessionId,
    callerId,
    url.href,
    action,
    await sha256(bytes)
  ]);
}

export function createApprovalStore({
  ttlMs = 60000,
  clock = () => performance.now()
} = {}) {
  if (
    !Number.isSafeInteger(ttlMs) ||
    ttlMs <= 0 ||
    ttlMs > 300000 ||
    typeof clock !== "function"
  ) {
    throw new TypeError("Invalid approval configuration");
  }

  const approvals = new Map();
  const capacity = 256;

  function now() {
    const value = clock();

    if (!Number.isFinite(value)) {
      throw new Error("Invalid approval clock");
    }

    return value;
  }

  async function issue(request) {
    const scope = await bindRequest(request);
    const issuedAt = now();

    for (const [token, approval] of approvals) {
      if (issuedAt >= approval.expiresAt) {
        approvals.delete(token);
      }
    }

    if (approvals.size >= capacity) {
      throw new Error("Approval capacity exceeded");
    }

    let token;

    do {
      token = globalThis.crypto.randomUUID();
    } while (approvals.has(token));

    approvals.set(token, {
      scope,
      expiresAt: issuedAt + ttlMs
    });

    return token;
  }

  async function consume(token, request) {
    if (typeof token !== "string") {
      return { allowed: false, reason: "INVALID_TOKEN" };
    }

    let scope;

    try {
      scope = await bindRequest(request);
    } catch {
      return { allowed: false, reason: "INVALID_SCOPE" };
    }

    const approval = approvals.get(token);

    if (!approval) {
      return { allowed: false, reason: "UNKNOWN_TOKEN" };
    }

    if (now() >= approval.expiresAt) {
      approvals.delete(token);

      return { allowed: false, reason: "APPROVAL_EXPIRED" };
    }

    if (approval.scope !== scope) {
      return { allowed: false, reason: "SCOPE_MISMATCH" };
    }

    approvals.delete(token);

    return { allowed: true, reason: "APPROVAL_CONSUMED" };
  }

  function revoke(token) {
    return approvals.delete(token);
  }

  return Object.freeze({
    issue,
    consume,
    revoke
  });
}
