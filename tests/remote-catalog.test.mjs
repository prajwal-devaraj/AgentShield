import test from "node:test";
import assert from "node:assert/strict";

import { createGuardedBridge } from
    "../src/runtime/guarded-bridge.mjs";

const validAction = Object.freeze({
    name: "list_services",
    effect: "read",
    availability: "bridge"
});

function setup(catalog) {
    let executions = 0;
    let disposals = 0;

    const bridge = createGuardedBridge({
        bridgeUrl: "https://partner.example/bridge/action-bridge.html",
        sessionId: "catalog-test",
        callerId: "test-agent",
        allowedActions: ["list_services"],

        createClient() {
            return {
                async connect() {},

                async request(type) {
                    if (type === "catalog") {
                        return catalog;
                    }

                    assert.equal(type, "execute");
                    executions++;
                    return { ok: true };
                },

                dispose() {
                    disposals++;
                }
            };
        }
    });

    return {
        bridge,
        executions: () => executions,
        disposals: () => disposals,

        dispatch() {
            return bridge.dispatch({
                destination: bridge.policyDestination,
                action: "list_services",
                payload: "{}"
            });
        }
    };
}

test("accepts a valid remote catalog", async () => {
    const s = setup([validAction]);
    const receipt = await s.dispatch();

    assert.equal(receipt.status, "EXECUTED");
    assert.equal(s.executions(), 1);
    assert.equal(s.disposals(), 1);
});

const invalidCatalogs = [
    ["null catalog", null],

    ["empty catalog", []],

    ["sparse catalog", new Array(2)],

    ["null catalog entry", [validAction, null]],

    ["invalid action name", [
        validAction,
        { ...validAction, name: "invalid action" }
    ]],

    ["missing effect", [
        { name: "list_services", availability: "bridge" }
    ]],

    ["invalid availability", [
        { ...validAction, availability: "unknown" }
    ]],

    ["duplicate identical actions", [
        validAction,
        { ...validAction }
    ]],

    ["conflicting duplicate actions", [
        validAction,
        { ...validAction, effect: "write" }
    ]],

    ["oversized catalog",
        Array.from({ length: 65 }, (_, index) => ({
            ...validAction,
            name: index === 0
                ? "list_services"
                : "action_" + index
        }))
    ],

    ["missing requested action", [
        { ...validAction, name: "other_action" }
    ]],

    ["remote write action", [
        { ...validAction, effect: "write" }
    ]],

    ["local-only action", [
        { ...validAction, availability: "local-only" }
    ]]
];

for (const [name, catalog] of invalidCatalogs) {
    test("rejects " + name, async () => {
        const s = setup(catalog);
        const receipt = await s.dispatch();

        assert.notEqual(receipt.status, "EXECUTED");
        assert.equal(s.executions(), 0);
        assert.equal(s.disposals(), 1);

        assert.equal(
            s.bridge.audit.snapshot().some(
                item => item.event === "ACTION_EXECUTED"
            ),
            false
        );
    });
}
