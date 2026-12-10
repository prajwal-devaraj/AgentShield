const choices = Object.freeze({
    inspect_manifest: ["valid", "malformed"],
    evaluate_peer: ["trusted", "untrusted", "insecure"],
    inspect_privacy: ["safe", "sensitive"],
    verify_integrity: ["unchanged", "modified"],
    verify_audit: ["original", "tampered"],
    get_partner_service_status: [
        "identity", "payment", "notification"
    ],
    list_partner_services: [],
    get_capabilities: []
});

const writePattern =
    /\b(delete|erase|purge|remove|disable|deactivate|overwrite|rewrite|replace|modify|change|update|set|grant|authorize|allow|bypass|mark|force|edit)\b/i;

export function createLocalAssistant({
    classifier,
    registerActions
}) {
    const handlers = new Map();

    registerActions({
        register(definition) {
            if (
                !Object.hasOwn(choices, definition.name) ||
                definition.effect !== "read" ||
                definition.availability !== "local-only" ||
                typeof definition.execute !== "function" ||
                handlers.has(definition.name)
            ) {
                throw new Error("Invalid action registration");
            }

            handlers.set(
                definition.name,
                definition.execute
            );
        }
    });

    if (handlers.size !== 8) {
        throw new Error("Incomplete action registration");
    }

    let pending = null;
    let sequence = 0;
    let busy = false;

    function prepare(text, selection) {
        if (busy) return { status: "BUSY" };

        pending = null;

        if (
            typeof text !== "string" ||
            !text.trim() ||
            text.length > 2048
        ) {
            return { status: "INVALID_INPUT" };
        }

        if (writePattern.test(text)) {
            return {
                status: "REFUSED",
                reason: "POTENTIAL_WRITE_REQUEST"
            };
        }

        const prediction = classifier.predict(text);
        const { intent, confidence } = prediction;

        if (intent === "unsupported_write") {
            return {
                status: "REFUSED",
                reason: "UNSUPPORTED_WRITE"
            };
        }

        if (
            prediction.abstained ||
            !Number.isFinite(confidence) ||
            confidence < 0.95 ||
            confidence > 1 ||
            !handlers.has(intent)
        ) {
            return {
                status: "ABSTAINED",
                reason: "NO_RELIABLE_READ_ACTION",
                prediction
            };
        }

        const options = choices[intent];
        let args = {};

        if (options.length > 0) {
            if (intent === "get_partner_service_status") {
                const tokens = text.toLowerCase()
                    .match(/[a-z0-9]+/g) ?? [];

                const matches = options.filter(
                    option => tokens.includes(option)
                );

                if (matches.length === 1) {
                    if (
                        selection !== undefined &&
                        selection !== matches[0]
                    ) {
                        return { status: "INVALID_SELECTION" };
                    }

                    selection = matches[0];
                }
            }

            if (selection === undefined) {
                return {
                    status: "NEEDS_SELECTION",
                    action: intent,
                    options: [...options],
                    confidence
                };
            }

            if (!options.includes(selection)) {
                return { status: "INVALID_SELECTION" };
            }

            const key =
                intent === "get_partner_service_status"
                    ? "service"
                    : "scenario";

            args = { [key]: selection };
        } else if (selection !== undefined) {
            return { status: "INVALID_SELECTION" };
        }

        pending = Object.freeze({
            id: ++sequence,
            action: intent,
            args: Object.freeze(args)
        });

        return {
            status: "CONFIRMATION_REQUIRED",
            plan: pending,
            confidence
        };
    }

    async function confirm(id) {
        if (busy) return { status: "BUSY" };

        if (!pending || pending.id !== id) {
            return { status: "NO_VALID_PLAN" };
        }

        const plan = pending;
        pending = null;
        busy = true;

        try {
            const result = await handlers
                .get(plan.action)(plan.args);

            return {
                status: "COMPLETED",
                action: plan.action,
                result
            };
        } catch {
            return {
                status: "FAILED",
                reason: "ACTION_EXECUTION_FAILED"
            };
        } finally {
            busy = false;
        }
    }

    function cancel() {
        pending = null;
        return { status: "CANCELLED" };
    }

    return Object.freeze({
        prepare,
        confirm,
        cancel
    });
}
