import {
  registerActions as registerLocalActions
} from "../site-actions.js";

export function registerActions(actions) {
  registerLocalActions({
    register(definition) {
      if (
        definition.effect !== "read" ||
        definition.availability !== "local-only"
      ) {
        throw new Error("Unsafe partner action");
      }

      actions.register({
        ...definition,
        availability: "bridge",
        callerOrigins: [
          "http://127.0.0.1:8093"
        ]
      });
    }
  });
}
