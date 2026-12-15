const serviceIds = Object.freeze([
    "identity",
    "payment",
    "notification"
]);

function exactKeys(value, keys) {
    return value !== null &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        Object.keys(value).length === keys.length &&
        keys.every(key => Object.hasOwn(value, key));
}

export function validatePartnerArguments(action, args) {
    switch (action) {
        case "list_services":
            return exactKeys(args, []);

        case "get_service_status":
            return exactKeys(args, ["service"]) &&
                typeof args.service === "string" &&
                serviceIds.includes(args.service);

        default:
            return false;
    }
}


const serviceNames = Object.freeze({
    identity: "Identity service",
    payment: "Payment service",
    notification: "Notification service"
});

function validService(service) {
    return exactKeys(service, ["id", "name", "status"]) &&
        typeof service.id === "string" &&
        Object.hasOwn(serviceNames, service.id) &&
        service.name === serviceNames[service.id] &&
        ["operational", "degraded"].includes(service.status);
}

export function validatePartnerResponse(action, args, result) {
    if (!validatePartnerArguments(action, args)) {
        return false;
    }

    const field = action === "list_services"
        ? "services"
        : "service";

    if (
        !exactKeys(result, ["source", "fictional", field]) ||
        result.source !== "ServiceDesk" ||
        result.fictional !== true
    ) {
        return false;
    }

    if (action === "list_services") {
        const services = result.services;

        return Array.isArray(services) &&
            services.length === 3 &&
            Array.from(services).every(validService) &&
            new Set(services.map(item => item.id)).size === 3;
    }

    return validService(result.service) &&
        result.service.id === args.service;
}
