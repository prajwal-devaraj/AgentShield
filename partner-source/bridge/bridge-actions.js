import {
  registerActions as registerLocalActions
} from "../site-actions.js";

const approvedActions = Object.freeze([
  "list_services",
  "get_service_status"
]);

import {
  deployment
} from "../deployment-settings.mjs";

const approvedOrigin = deployment.agentShieldOrigin;

export function selectPartnerBridgeActions(definitions) {
  if (!Array.isArray(definitions)) {
    throw new TypeError("Invalid partner action definitions");
  }

  const selected = new Map();

  for (const definition of definitions) {
    if (!definition || typeof definition.name !== "string") {
      throw new Error("Invalid partner action");
    }

    if (!approvedActions.includes(definition.name)) {
      continue;
    }

    if (
      selected.has(definition.name) ||
      definition.effect !== "read" ||
      definition.availability !== "local-only" ||
      typeof definition.execute !== "function"
    ) {
      throw new Error("Unsafe partner action");
    }

    selected.set(definition.name, {
      ...definition,
      availability: "bridge",
      callerOrigins: [approvedOrigin]
    });
  }

  if (selected.size !== approvedActions.length) {
    throw new Error("Required partner action unavailable");
  }

  return approvedActions.map(name => selected.get(name));
}

export function registerActions(actions) {
  if (
    typeof location !== "undefined" &&
    location.origin !== deployment.serviceDeskOrigin
  ) {
    throw new Error("Unexpected ServiceDesk deployment origin");
  }

  const definitions = [];

  registerLocalActions({
    register(definition) {
      definitions.push(definition);
    }
  });

  const approved = selectPartnerBridgeActions(definitions);

  for (const definition of approved) {
    actions.register(definition);
  }
}
