import test from "node:test";
import assert from "node:assert/strict";

import { formatAssistantResponse as format } from
    "../src/intelligence/response-formatter.mjs";

const services = [
    {
        id: "identity",
        name: "Identity service",
        status: "operational"
    },
    {
        id: "payment",
        name: "Payment service",
        status: "degraded"
    },
    {
        id: "notification",
        name: "Notification service",
        status: "operational"
    }
];

function directory(overrides = {}) {
    return {
        status: "COMPLETED",
        action: "list_partner_services",
        result: {
            source: "ServiceDesk",
            fictional: true,
            auditRecorded: true,
            services,
            ...overrides
        }
    };
}

test("formats verified service directory", () => {
    const text = format(directory());

    assert.match(text, /Identity service: operational/);
    assert.match(text, /Payment service: degraded/);
    assert.match(text, /Notification service: operational/);
    assert.match(text, /Fictional service data/);
    assert.match(text, /recorded in the communication audit ledger/);
});

test("formats verified individual service", () => {
    const text = format({
        status: "COMPLETED",
        action: "get_partner_service_status",
        result: {
            source: "ServiceDesk",
            fictional: true,
            auditRecorded: true,
            service: services[1]
        }
    });

    assert.match(text, /Payment service: degraded/);
});

test("rejects unrecorded partner result", () => {
    assert.equal(
        format(directory({ auditRecorded: false })),
        "No verified partner result available."
    );
});

test("rejects malformed service records", () => {
    assert.equal(
        format(directory({ services: [null, null, null] })),
        "No verified partner result available."
    );
});

test("rejects duplicate services", () => {
    assert.equal(
        format(directory({
            services: [services[0], services[0], services[2]]
        })),
        "No verified partner result available."
    );
});

test("rejects invented service status", () => {
    const invalid = structuredClone(services);
    invalid[1].status = "unknown";

    assert.equal(
        format(directory({ services: invalid })),
        "No verified partner result available."
    );
});

test("explains refused write request", () => {
    assert.match(
        format({ status: "REFUSED" }),
        /No action was executed/
    );
});

test("explains low confidence abstention", () => {
    assert.match(
        format({ status: "ABSTAINED" }),
        /could not confidently identify/
    );
});

test("requires confirmation before execution", () => {
    assert.match(
        format({ status: "CONFIRMATION_REQUIRED" }),
        /before confirming execution/
    );
});

test("handles missing response safely", () => {
    assert.equal(
        format(null),
        "No verified response available."
    );
});
