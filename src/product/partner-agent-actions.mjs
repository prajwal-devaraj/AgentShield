const serviceNames = Object.freeze({
  identity: "Identity service",
  payment: "Payment service",
  notification: "Notification service"
});

function exactKeys(value, keys) {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every(key => Object.hasOwn(value, key));
}

function validateService(service) {
  if (
    !exactKeys(service, ["id", "name", "status"]) ||
    typeof service.id !== "string" ||
    !Object.hasOwn(serviceNames, service.id) ||
    service.name !== serviceNames[service.id] ||
    !["operational", "degraded"].includes(service.status)
  ) {
    throw new Error("Invalid partner response");
  }

  return {
    id: service.id,
    name: service.name,
    status: service.status
  };
}

function validateResult(receipt, field) {
  if (
    receipt?.status !== "EXECUTED" ||
    receipt.auditRecorded !== true
  ) {
    throw new Error("Verified partner result unavailable");
  }

  const result = receipt.result;

  if (
    !exactKeys(result, ["source", "fictional", field]) ||
    result.source !== "ServiceDesk" ||
    result.fictional !== true
  ) {
    throw new Error("Invalid partner response");
  }

  return result[field];
}

export function registerPartnerActions(actions, getSession) {
  if (typeof getSession !== "function") {
    throw new TypeError("Partner session required");
  }

  actions.register({
    name: "list_partner_services",
    description: "Retrieve fictional services through the security gateway.",
    effect: "read",
    availability: "local-only",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },

    async execute(args) {
      if (!exactKeys(args, [])) {
        throw new TypeError("Invalid arguments");
      }

      const receipt = await getSession().listServices();
      const services = validateResult(receipt, "services");

      if (!Array.isArray(services) || services.length !== 3) {
        throw new Error("Invalid partner response");
      }

      const validated = services.map(validateService);

      if (new Set(validated.map(item => item.id)).size !== 3) {
        throw new Error("Invalid partner response");
      }

      return {
        source: "ServiceDesk",
        fictional: true,
        services: validated,
        auditRecorded: true
      };
    }
  });

  actions.register({
    name: "get_partner_service_status",
    description: "Retrieve a fictional service status through the security gateway.",
    effect: "read",
    availability: "local-only",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          enum: Object.keys(serviceNames)
        }
      },
      required: ["service"],
      additionalProperties: false
    },

    async execute(args) {
      if (
        !exactKeys(args, ["service"]) ||
        typeof args.service !== "string" ||
        !Object.hasOwn(serviceNames, args.service)
      ) {
        throw new TypeError("Invalid arguments");
      }

      const requestedService = args.service;

      const receipt =
        await getSession().getServiceStatus(requestedService);

      const service = validateService(
        validateResult(receipt, "service")
      );

      if (service.id !== requestedService) {
        throw new Error("Partner response mismatch");
      }

      return {
        source: "ServiceDesk",
        fictional: true,
        service,
        auditRecorded: true
      };
    }
  });
}
