import test from "node:test";
import assert from "node:assert/strict";

import {
    registerActions,
    selectPartnerBridgeActions
} from "../partner-source/bridge/bridge-actions.js";

function definition(name, overrides = {}) {
    return {
        name,
        effect: "read",
        availability: "local-only",
        async execute() {
            return {};
        },
        ...overrides
    };
}

function approved() {
    return [
        definition("list_services"),
        definition("get_service_status")
    ];
}

test("actual bridge exports exactly two approved actions", () => {
    const registered = [];

    registerActions({
        register(action) {
            registered.push(action);
        }
    });

    assert.deepEqual(
        registered.map(action => action.name),
        ["list_services", "get_service_status"]
    );

    for (const action of registered) {
        assert.equal(action.effect, "read");
        assert.equal(action.availability, "bridge");

        assert.deepEqual(action.callerOrigins, [
            "http://127.0.0.1:8093"
        ]);
    }
});

test("future unapproved actions remain private", () => {
    const selected = selectPartnerBridgeActions([
        ...approved(),
        definition("internal_report"),
        definition("update_service_status", {
            effect: "write"
        })
    ]);

    assert.equal(selected.length, 2);
});

test("rejects duplicate approved definitions", () => {
    assert.throws(() => selectPartnerBridgeActions([
        ...approved(),
        definition("list_services")
    ]), /Unsafe partner action/);
});

test("rejects missing required action", () => {
    assert.throws(() => selectPartnerBridgeActions([
        definition("list_services")
    ]), /Required partner action unavailable/);
});

test("rejects approved action changed to write", () => {
    const definitions = approved();
    definitions[0].effect = "write";

    assert.throws(() =>
        selectPartnerBridgeActions(definitions),
        /Unsafe partner action/
    );
});

test("rejects unexpected action availability", () => {
    const definitions = approved();
    definitions[0].availability = "bridge";

    assert.throws(() =>
        selectPartnerBridgeActions(definitions),
        /Unsafe partner action/
    );
});

test("enforces trusted caller origin", () => {
    const definitions = approved();

    definitions[0].callerOrigins = [
        "https://untrusted.example"
    ];

    const selected = selectPartnerBridgeActions(definitions);

    assert.deepEqual(selected[0].callerOrigins, [
        "http://127.0.0.1:8093"
    ]);
});

test("rejects approved action without execution handler", () => {
    const definitions = approved();
    delete definitions[0].execute;

    assert.throws(() =>
        selectPartnerBridgeActions(definitions),
        /Unsafe partner action/
    );
});
