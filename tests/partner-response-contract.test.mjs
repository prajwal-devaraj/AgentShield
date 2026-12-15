import test from "node:test";
import assert from "node:assert/strict";

import { createPartnerSession } from
    "../src/product/partner-session.mjs";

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
        source: "ServiceDesk",
        fictional: true,
        services: structuredClone(services),
        ...overrides
    };
}

function individual(service = services[1]) {
    return {
        source: "ServiceDesk",
        fictional: true,
        service: structuredClone(service)
    };
}

function setup(response) {
    return createPartnerSession({
        callerOrigin: "http://127.0.0.1:8093",

        createClient() {
            return {
                async connect() {},

                async request(type) {
                    if (type === "catalog") {
                        return [
                            "list_services",
                            "get_service_status"
                        ].map(name => ({
                            name,
                            effect: "read",
                            availability: "bridge"
                        }));
                    }

                    assert.equal(type, "execute");
                    return response;
                },

                dispose() {}
            };
        }
    });
}

test("valid directory produces successful audit evidence", async () => {
    const session = setup(directory());
    const receipt = await session.listServices();

    assert.equal(receipt.status, "EXECUTED");
    assert.equal(receipt.auditRecorded, true);

    const evidence = await session.verifyEvidence();

    assert.equal(evidence.report.valid, true);
    assert.equal(evidence.entries.at(-1).event, "ACTION_EXECUTED");
});

test("valid individual service produces verified response", async () => {
    const session = setup(individual());
    const receipt = await session.getServiceStatus("payment");

    assert.equal(receipt.status, "EXECUTED");
    assert.equal(receipt.result.service.id, "payment");
});

const invalidDirectories = [
    ["missing response", null],
    ["wrong source", directory({ source: "Unknown" })],
    ["non-fictional data", directory({ fictional: false })],
    ["unexpected fields", directory({ extra: true })],
    ["duplicate services", directory({
        services: [services[0], services[0], services[2]]
    })],
    ["missing service", directory({
        services: services.slice(0, 2)
    })],
    ["sparse service list", directory({
        services: new Array(3)
    })]
];

async function assertRejected(session, receipt) {
    assert.notEqual(receipt.status, "EXECUTED");

    const evidence = await session.verifyEvidence();

    assert.equal(evidence.report.valid, true);
    assert.equal(evidence.clientCreations, 1);

    assert.equal(
        evidence.entries.some(
            item => item.event === "ACTION_EXECUTED"
        ),
        false
    );
}

for (const [name, response] of invalidDirectories) {
    test("rejects " + name + " before success audit", async () => {
        const session = setup(response);
        await assertRejected(
            session,
            await session.listServices()
        );
    });
}

test("rejects mismatched service identity", async () => {
    const session = setup(individual(services[0]));

    await assertRejected(
        session,
        await session.getServiceStatus("payment")
    );
});

test("rejects unsupported remote status", async () => {
    const session = setup(individual({
        ...services[1],
        status: "unknown"
    }));

    await assertRejected(
        session,
        await session.getServiceStatus("payment")
    );
});
