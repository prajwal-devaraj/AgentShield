import test from "node:test";
import assert from "node:assert/strict";

import { createGuardedBridge } from
    "../src/runtime/guarded-bridge.mjs";

import { validatePartnerArguments } from
    "../src/product/partner-contract.mjs";

function setup() {
    let created = 0;
    const executed = [];

    const bridge = createGuardedBridge({
        bridgeUrl: "https://partner.example/bridge/action-bridge.html",
        sessionId: "contract-test",
        callerId: "test-agent",
        allowedActions: [
            "list_services",
            "get_service_status"
        ],
        validateArguments: validatePartnerArguments,

        createClient() {
            created++;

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
                    executed.push(payload);
                    return { ok: true };
                },

                dispose() {}
            };
        }
    });

    return {
        bridge,
        executed,
        created: () => created,

        dispatch(action, args) {
            return bridge.dispatch({
                destination: bridge.policyDestination,
                action,
                payload: JSON.stringify(args)
            });
        }
    };
}

test("allows valid service directory arguments", async () => {
    const s = setup();
    const result = await s.dispatch("list_services", {});

    assert.equal(result.status, "EXECUTED");
    assert.equal(s.created(), 1);
    assert.deepEqual(s.executed[0].args, {});
});

test("allows an approved service identifier", async () => {
    const s = setup();

    const result = await s.dispatch(
        "get_service_status",
        { service: "payment" }
    );

    assert.equal(result.status, "EXECUTED");
    assert.deepEqual(s.executed[0].args, {
        service: "payment"
    });
});

const invalidRequests = [
    ["list_services", { extra: true }],
    ["list_services", []],
    ["get_service_status", {}],
    ["get_service_status", { service: "unknown" }],
    ["get_service_status", { service: 123 }],
    ["get_service_status", { service: "payment", extra: true }],
    ["get_service_status", null]
];

for (const [action, args] of invalidRequests) {
    test("blocks invalid arguments: " +
        action + " " + JSON.stringify(args), async () => {

        const s = setup();
        const result = await s.dispatch(action, args);

        assert.notEqual(result.status, "EXECUTED");
        assert.equal(s.created(), 0);
        assert.equal(s.executed.length, 0);

        assert.equal(
            s.bridge.audit.snapshot().some(
                entry => entry.event === "ACTION_EXECUTED"
            ),
            false
        );
    });
}

test("preserves privacy enforcement", async () => {
    const s = setup();

    const result = await s.dispatch("get_service_status", {
        service: "payment",
        email: "demo@example.com"
    });

    assert.notEqual(result.status, "EXECUTED");
    assert.equal(s.created(), 0);
});

test("preserves action authorization", async () => {
    const s = setup();

    const result = await s.dispatch(
        "update_service_status",
        { service: "payment" }
    );

    assert.notEqual(result.status, "EXECUTED");
    assert.equal(s.created(), 0);
});

test("rejects invalid validator configuration", () => {
    assert.throws(() => createGuardedBridge({
        bridgeUrl: "https://partner.example/bridge/action-bridge.html",
        sessionId: "contract-test",
        callerId: "test-agent",
        createClient() {},
        validateArguments: "invalid"
    }), /Invalid argument validator/);
});
