export function formatAssistantResponse(response) {
    if (!response || typeof response !== "object") {
        return "No verified response available.";
    }

    const result = response.result;

    switch (response.status) {
        case "REFUSED":
            return "Request refused. The local assistant supports read-only operations. No action was executed.";

        case "ABSTAINED":
            return "The model could not confidently identify a supported action. Try a more specific request.";

        case "NEEDS_SELECTION":
            return "Select the required service or fictional inspection scenario before continuing.";

        case "CONFIRMATION_REQUIRED":
            return "Review the proposed read action and its arguments before confirming execution.";

        case "CANCELLED":
            return "The pending action was cancelled.";

        case "FAILED":
            return "The requested action failed. No verified result is available.";

        case "COMPLETED":
            break;

        default:
            return "No executable action was prepared.";
    }

    if (!result || typeof result !== "object") {
        return "No verified result available.";
    }

    if (
        response.action === "list_partner_services" &&
        result.source === "ServiceDesk" &&
        result.fictional === true &&
        result.auditRecorded === true &&
        Array.isArray(result.services)
    ) {
        return [
            "ServiceDesk availability report",
            "",
            ...result.services.map(service =>
                service.name + ": " + service.status
            ),
            "",
            "Fictional service data.",
            "Execution recorded in the communication audit ledger."
        ].join("\n");
    }

    if (
        response.action === "get_partner_service_status" &&
        result.source === "ServiceDesk" &&
        result.fictional === true &&
        result.auditRecorded === true &&
        result.service
    ) {
        return [
            result.service.name + ": " + result.service.status,
            "",
            "Fictional service data.",
            "Execution recorded in the communication audit ledger."
        ].join("\n");
    }

    if (
        response.action === "get_capabilities" &&
        result.product === "AgentShield"
    ) {
        return [
            "AgentShield security capabilities",
            "",
            "Inspect agent manifests and trust policies.",
            "Identify sensitive data patterns.",
            "Verify resource integrity and audit evidence.",
            "Retrieve fictional ServiceDesk information through guarded read actions.",
            "",
            "Local inference requires no external AI provider.",
            "Security inspections use controlled fictional scenarios."
        ].join("\n");
    }

    return "Inspection returned. Review the technical evidence for the actual security decision.";
}
