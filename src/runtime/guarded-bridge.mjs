import {
  createAuditedGateway
} from "../security/audited-gateway.mjs";

const actionNames = Object.freeze([
  "inspect_manifest",
  "evaluate_peer",
  "inspect_privacy",
  "verify_integrity",
  "verify_audit",
  "get_capabilities"
]);

function catalogAllowsRead(catalog, action) {
  if (
    !Array.isArray(catalog) ||
    catalog.length === 0 ||
    catalog.length > 64
  ) {
    return false;
  }

  const entries = new Map();

  for (const item of catalog) {
    if (
      item === null ||
      typeof item !== "object" ||
      Array.isArray(item) ||
      !Object.hasOwn(item, "name") ||
      !Object.hasOwn(item, "effect") ||
      !Object.hasOwn(item, "availability") ||
      typeof item.name !== "string" ||
      !/^[A-Za-z][\w-]{0,79}$/.test(item.name) ||
      !["read", "write", "irreversible"].includes(item.effect) ||
      !["bridge", "local-only"].includes(item.availability) ||
      entries.has(item.name)
    ) {
      return false;
    }

    entries.set(item.name, item);
  }

  const selected = entries.get(action);

  return selected !== undefined &&
    selected.effect === "read" &&
    selected.availability === "bridge";
}

export function createGuardedBridge({
  bridgeUrl,
  sessionId,
  callerId,
  createClient,
  allowLoopback = false,
  allowedActions = actionNames,
  validateArguments,
  validateResponse
}) {
  const url = new URL(bridgeUrl);

  const localDevelopment =
    allowLoopback === true &&
    url.protocol === "http:" &&
    url.hostname === "127.0.0.1";

  if (
    (!localDevelopment && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    url.href.includes("#") ||
    url.href.includes("?") ||
    !url.pathname.endsWith("/bridge/action-bridge.html")
  ) {
    throw new TypeError("Unsafe bridge configuration");
  }

  if (typeof createClient !== "function") {
    throw new TypeError("Bridge client factory required");
  }

  if (
    validateArguments !== undefined &&
    typeof validateArguments !== "function"
  ) {
    throw new TypeError("Invalid argument validator");
  }

  if (
    validateResponse !== undefined &&
    typeof validateResponse !== "function"
  ) {
    throw new TypeError("Invalid response validator");
  }

  const transportUrl = url.href;

  // Loopback development uses a synthetic policy identity.
  // This does not imply that the HTTP transport uses TLS.
  const policyDestination = localDevelopment
    ? "https://loopback.agentshield.example:" +
      (url.port || "80") + url.pathname
    : transportUrl;

  if (
    !Array.isArray(allowedActions) ||
    allowedActions.length === 0 ||
    allowedActions.length > 64
  ) {
    throw new TypeError("Invalid trusted action list");
  }

  const trustedActions = new Set();

  for (const name of allowedActions) {
    if (
      typeof name !== "string" ||
      !/^[A-Za-z][\w-]{0,79}$/.test(name) ||
      trustedActions.has(name)
    ) {
      throw new TypeError("Invalid trusted action list");
    }

    trustedActions.add(name);
  }

  let remoteDispatches = 0;

  const gateway = createAuditedGateway({
    sessionId,
    callerId,

    rules: [...trustedActions].map(action => ({
      destination: policyDestination,
      action,
      effect: "read"
    })),

    execute: async request => {
      const args = JSON.parse(request.payload);

      if (
        validateArguments &&
        validateArguments(
          request.action,
          structuredClone(args)
        ) !== true
      ) {
        throw new Error("Invalid remote action arguments");
      }

      const client = createClient(transportUrl);

      try {
        await client.connect();

        const catalog = await client.request("catalog");

        if (!catalogAllowsRead(catalog, request.action)) {
          throw new Error("Invalid remote action catalog");
        }

        remoteDispatches++;

        const result = await client.request("execute", {
          name: request.action,
          args: structuredClone(args),
          requestId: crypto.randomUUID()
        });

        if (!validateResponse) {
          return result;
        }

        const snapshot = structuredClone(result);

        if (
          validateResponse(
            request.action,
            structuredClone(args),
            structuredClone(snapshot)
          ) !== true
        ) {
          throw new Error("Invalid remote action response");
        }

        return snapshot;
      } finally {
        client.dispose();
      }
    }
  });

  async function dispatch(request) {
    const result = await gateway.agent.dispatch(request);

    return {
      ...result,
      remoteDispatches
    };
  }

  return Object.freeze({
    dispatch,
    audit: gateway.audit,
    policyDestination,
    transportUrl,
    transportMode: localDevelopment
      ? "loopback-http-development"
      : "https"
  });
}
