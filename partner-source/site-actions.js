import {
  serviceIds,
  listServices,
  getServiceStatus
} from "./service-engine.mjs";

function validArguments(args, keys) {
  return args !== null &&
    typeof args === "object" &&
    !Array.isArray(args) &&
    Object.keys(args).length === keys.length &&
    keys.every(key => Object.hasOwn(args, key));
}

export function registerActions(actions) {
  actions.register({
    name: "list_services",
    description: "List fictional service availability.",
    effect: "read",
    availability: "local-only",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },
    execute(args) {
      if (!validArguments(args, [])) {
        throw new TypeError("Invalid arguments");
      }

      return listServices();
    }
  });

  actions.register({
    name: "get_service_status",
    description: "Retrieve the status of a fictional service.",
    effect: "read",
    availability: "local-only",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          enum: [...serviceIds]
        }
      },
      required: ["service"],
      additionalProperties: false
    },
    execute(args) {
      if (!validArguments(args, ["service"])) {
        throw new TypeError("Invalid arguments");
      }

      return getServiceStatus(args.service);
    }
  });
}
