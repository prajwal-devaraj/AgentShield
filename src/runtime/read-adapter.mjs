import {
  createAuditedGateway
} from "../security/audited-gateway.mjs";

export function createRuntimeReadAdapter({
  scope,
  sessionId,
  callerId,
  actions,
  auditOptions = {}
}) {
  const url = new URL(scope.base);

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.href.includes("#") ||
    url.href.includes("?")
  ) {
    throw new TypeError("Invalid runtime scope");
  }

  if (
    typeof scope.network !== "string" ||
    !scope.network.trim() ||
    scope.network.length > 128
  ) {
    throw new TypeError("Invalid network identity");
  }

  if (!Array.isArray(actions) || !actions.length) {
    throw new TypeError("Expected trusted action definitions");
  }

  const trustedScope = Object.freeze({
    base: url.href.replace(/\/$/, ""),
    network: scope.network
  });

  const destination = url.href;
  const handlers = new Map();
  const definitions = [];

  for (const action of actions) {
    const definition = structuredClone(action.definition);

    if (
      !definition ||
      definition.effect !== "read" ||
      !/^[A-Za-z][\w-]{0,79}$/.test(definition.name || "") ||
      typeof action.execute !== "function"
    ) {
      throw new TypeError("Unsupported runtime action");
    }

    if (handlers.has(definition.name)) {
      throw new TypeError("Duplicate runtime action");
    }

    handlers.set(definition.name, action.execute);
    definitions.push(definition);
  }

  const gateway = createAuditedGateway({
    sessionId,
    callerId,
    auditOptions,
    rules: definitions.map(definition => ({
      destination,
      action: definition.name,
      effect: "read"
    })),
    execute: async request => {
      const handler = handlers.get(request.action);

      if (!handler) {
        throw new Error("Unknown trusted handler");
      }

      return handler(JSON.parse(request.payload));
    }
  });

  let registered = false;

  function registerWith(registry) {
    if (registered) {
      throw new Error("Adapter already registered");
    }

    if (typeof registry?.register !== "function") {
      throw new TypeError("Invalid action registry");
    }

    registered = true;

    return Object.freeze(
      definitions.map(definition => {
        const name = definition.name;

        return registry.register(
          trustedScope,
          structuredClone(definition),
          async args => {
            const result = await gateway.agent.dispatch({
              destination,
              action: name,
              payload: JSON.stringify(args)
            });

            if (result.status !== "EXECUTED") {
              throw new Error(
                `AgentShield: ${result.reason}`
              );
            }

            return result.result;
          }
        );
      })
    );
  }

  return Object.freeze({
    registerWith,
    audit: gateway.audit
  });
}
