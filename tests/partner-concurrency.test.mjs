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

function deferred() {
    let resolve;

    const promise = new Promise(done => {
        resolve = done;
    });

    return { promise, resolve };
}

function setup({ failFirst = false } = {}) {
    const started = deferred();
    const release = deferred();

    let executions = 0;

    const session = createPartnerSession({
        callerOrigin: "http://127.0.0.1:8093",

        createClient() {
            return {
                async connect() {},

                async request(type, payload) {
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

                    executions++;

                    if (executions === 1) {
                        started.resolve();
                        await release.promise;

                        if (failFirst) {
                            throw new Error("Simulated failure");
                        }
                    }

                    if (payload.name === "list_services") {
                        return {
                            source: "ServiceDesk",
                            fictional: true,
                            services: structuredClone(services)
                        };
                    }

                    return {
                        source: "ServiceDesk",
                        fictional: true,
                        service: structuredClone(
                            services.find(
                                item => item.id === payload.args.service
                            )
                        )
                    };
                },

                dispose() {}
            };
        }
    });

    return {
        session,
        started,
        release,
        executions: () => executions
    };
}

test("rejects concurrent partner requests", async () => {
    const s = setup();
    const first = s.session.listServices();

    await s.started.promise;

    try {
        const second =
            await s.session.getServiceStatus("payment");

        assert.equal(second.status, "BUSY");
        assert.equal(second.reason, "PARTNER_SESSION_BUSY");
        assert.equal(second.auditRecorded, false);
        assert.equal(second.clientCreations, 1);
        assert.equal(s.executions(), 1);
    } finally {
        s.release.resolve();
        await first;
    }

    assert.equal((await first).status, "EXECUTED");
});

test("releases execution lock after success", async () => {
    const s = setup();
    const first = s.session.listServices();

    await s.started.promise;
    s.release.resolve();

    assert.equal((await first).status, "EXECUTED");

    const next =
        await s.session.getServiceStatus("payment");

    assert.equal(next.status, "EXECUTED");
    assert.equal(s.executions(), 2);
});

test("releases execution lock after failure", async () => {
    const s = setup({ failFirst: true });
    const first = s.session.listServices();

    await s.started.promise;
    s.release.resolve();

    assert.notEqual((await first).status, "EXECUTED");

    const next =
        await s.session.getServiceStatus("payment");

    assert.equal(next.status, "EXECUTED");
    assert.equal(s.executions(), 2);
});

test("identifies an in-progress audit snapshot", async () => {
    const s = setup();
    const first = s.session.listServices();

    await s.started.promise;

    try {
        const evidence = await s.session.verifyEvidence();

        assert.equal(evidence.report.valid, true);
        assert.equal(evidence.inFlight, true);
        assert.equal(evidence.clientCreations, 1);
        assert.equal(evidence.entries.length, 1);
    } finally {
        s.release.resolve();
        await first;
    }

    const completed = await s.session.verifyEvidence();

    assert.equal(completed.inFlight, false);
    assert.equal(completed.entries.length, 2);
});

test("concurrent refusal does not create success evidence", async () => {
    const s = setup();
    const first = s.session.listServices();

    await s.started.promise;

    try {
        const second = await s.session.listServices();

        assert.equal(second.status, "BUSY");
    } finally {
        s.release.resolve();
        await first;
    }

    const evidence = await s.session.verifyEvidence();

    assert.equal(evidence.report.valid, true);
    assert.equal(evidence.clientCreations, 1);
    assert.equal(evidence.entries.length, 2);

    assert.equal(
        evidence.entries.filter(
            item => item.event === "ACTION_EXECUTED"
        ).length,
        1
    );
});
