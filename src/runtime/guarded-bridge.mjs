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

export function createGuardedBridge({
  bridgeUrl,
  sessionId,
  callerId,
  createClient,
  allowLoopback = false,
  allowedActions = actionNames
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
      const client = createClient(transportUrl);

      try {
        await client.connect();

        const catalog = await client.request("catalog");

        if (
          !Array.isArray(catalog) ||
          !catalog.some(item =>
            item.name === request.action &&
            item.effect === "read" &&
            item.availability === "bridge"
          )
        ) {
          throw new Error("Remote action unavailable");
        }

        remoteDispatches++;

        return await client.request("execute", {
          name: request.action,
          args: JSON.parse(request.payload),
          requestId: crypto.randomUUID()
        });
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
