import test from "node:test";
import assert from "node:assert/strict";

import {
  registerActions
} from "../src/product/agent-actions.mjs";

import {
  scenarios
} from "../src/product/security-console.mjs";

function registry() {
  const actions = new Map();

  registerActions({
    register(definition) {
      assert.equal(actions.has(definition.name), false);
      actions.set(definition.name, definition);
    }
  });

  return actions;
}

test("registers exactly six read-only local actions", () => {
  const actions = registry();

  assert.equal(actions.size, 6);

  for (const action of actions.values()) {
    assert.equal(action.effect, "read");
    assert.equal(action.availability, "local-only");
    assert.equal(typeof action.execute, "function");
  }
});

test("all eleven agent scenarios execute correctly", async () => {
  const actions = registry();

  const expected = {
    inspect_manifest: ["valid", [true, false]],
    evaluate_peer: ["allowed", [true, false, false]],
    inspect_privacy: ["sensitive", [false, true]],
    verify_integrity: ["verified", [true, false]],
    verify_audit: ["valid", [true, false]]
  };

  let count = 0;

  for (const [name, options] of Object.entries(scenarios)) {
    const [field, values] = expected[name];

    for (const [index, scenario] of options.entries()) {
      const result = await actions.get(name).execute({
        scenario
      });

      assert.equal(result.ok, true);
      assert.equal(result.report[field], values[index]);

      if (name === "inspect_privacy") {
        assert.equal(result.report.valid, true);
      }

      count++;
    }
  }

  assert.equal(count, 11);
});

test("rejects unsupported scenarios", async () => {
  const actions = registry();

  for (const name of Object.keys(scenarios)) {
    const result = await actions.get(name).execute({
      scenario: "unsupported"
    });

    assert.equal(result.ok, false);
    assert.equal(result.reason, "INVALID_SCENARIO");
  }
});

test("rejects additional and malformed arguments", async () => {
  const action = registry().get("inspect_privacy");

  for (const args of [
    null,
    [],
    {},
    { scenario: 123 },
    { scenario: "safe", payload: "unexpected" }
  ]) {
    const result = await action.execute(args);
    assert.equal(result.ok, false);
  }
});

test("reports real capabilities and limitations", () => {
  const action = registry().get("get_capabilities");
  const result = action.execute({});

  assert.equal(result.product, "AgentShield");
  assert.equal(result.externalRequests, false);
  assert.equal(result.irreversibleActions, false);
  assert.equal(result.privacyDetection, "heuristic");

  assert.equal(action.execute({ extra: true }).ok, false);
});
