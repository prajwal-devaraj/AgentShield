const services = Object.freeze({
  identity: Object.freeze({
    name: "Identity service",
    status: "operational"
  }),
  payment: Object.freeze({
    name: "Payment service",
    status: "degraded"
  }),
  notification: Object.freeze({
    name: "Notification service",
    status: "operational"
  })
});

export const serviceIds = Object.freeze(
  Object.keys(services)
);

export function listServices() {
  return {
    source: "ServiceDesk",
    fictional: true,
    services: serviceIds.map(id => ({
      id,
      ...services[id]
    }))
  };
}

export function getServiceStatus(id) {
  if (
    typeof id !== "string" ||
    !Object.hasOwn(services, id)
  ) {
    throw new TypeError("Unknown service");
  }

  return {
    source: "ServiceDesk",
    fictional: true,
    service: {
      id,
      ...services[id]
    }
  };
}
