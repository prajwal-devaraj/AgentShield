import {
  registerActions as registerLocalActions
} from "../src/product/agent-actions.mjs";

import {
  deployment
} from "../deployment-settings.mjs";

class BridgeActions {
  static CALLERS = [
    "http://127.0.0.1:8094"
  ];

  static registerActions(actions) {
    if (deployment.mode === "production") {
      return;
    }

    const local = new Map();

    registerLocalActions({
      register(definition) {
        local.set(definition.name, definition);
      }
    });

    function read(name) {
      const definition = local.get(name);

      if (
        !definition ||
        definition.effect !== "read" ||
        definition.availability !== "local-only"
      ) {
        throw new Error("Unsafe bridge action configuration");
      }

      return definition;
    }

    actions.register({
      ...read("inspect_manifest"),
      name: "inspect_manifest",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });

    actions.register({
      ...read("evaluate_peer"),
      name: "evaluate_peer",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });

    actions.register({
      ...read("inspect_privacy"),
      name: "inspect_privacy",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });

    actions.register({
      ...read("verify_integrity"),
      name: "verify_integrity",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });

    actions.register({
      ...read("verify_audit"),
      name: "verify_audit",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });

    actions.register({
      ...read("get_capabilities"),
      name: "get_capabilities",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS
    });
  }
}

export const registerActions = BridgeActions.registerActions;
