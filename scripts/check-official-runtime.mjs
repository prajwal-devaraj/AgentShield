import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

import {
  createRuntimeReadAdapter
} from "../src/runtime/read-adapter.mjs";

import {
  verifyAuditLedger
} from "../src/security/audit-ledger.mjs";

const revision =
  "7d99d6361743812963d071c65705a151e1e09293";

const reference = process.env.AGENTIC_REFERENCE;

if (!reference) {
  throw new Error("Set AGENTIC_REFERENCE first");
}

const source = execFileSync("git", [
  "--no-pager",
  "-C",
  reference,
  "show",
  `${revision}:skills/agentify-website/runtime/actions.js`
], {
  encoding: "utf8",
  maxBuffer: 2 * 1024 * 1024
});

const { ActionRegistry } = await import(
  "data:text/javascript;base64," +
  Buffer.from(source).toString("base64")
);

const scope = Object.freeze({
  base: "https://partner.example",
  network: "demo_network"
});

function definition(effect = "read") {
  return {
    name: "inspect_message",
    description: "Inspect a demonstration message",
    effect,
    inputSchema: {
      type: "object",
      properties: {
        message: {
          type: "string",
          maxLength: 120
        }
      },
      required: ["message"],
      additionalProperties: false
    }
  };
}

function setup(options = {}) {
  const calls = [];
  const registry = new ActionRegistry();

  const adapter = createRuntimeReadAdapter({
    scope,
    sessionId: "runtime-test",
    callerId: "trusted-test-client",
    actions: [{
      definition: definition(),
      execute: async args => {
        calls.push(args);
        return { accepted: true };
      }
    }],
    ...options
  });

  const [ref] = adapter.registerWith(registry);

  function prepare(message) {
    return registry.prepare({
      kind: "action",
      action: ref,
      arguments: { message }
    });
  }

  return {
    registry,
    adapter,
    calls,
    prepare
  };
}

test("registers with the official action registry", () => {
  const { registry } = setup();

  const catalog = registry.catalog(scope);

  assert.equal(catalog.length, 1);
  assert.equal(catalog[0].name, "inspect_message");
  assert.equal(catalog[0].effect, "read");
});

test("executes authorized runtime actions", async () => {
  const { registry, prepare, calls } = setup();

  const receipts = await registry.execute(
    prepare("Ordinary demonstration"),
    async () => true,
    "allowed"
  );

  assert.equal(receipts[0].status, "succeeded");
  assert.equal(calls.length, 1);
});

test("blocks sensitive runtime arguments", async () => {
  const { registry, prepare, adapter, calls } = setup();

  const receipts = await registry.execute(
    prepare("Contact demo@example.com"),
    async () => true,
    "blocked"
  );

  assert.equal(receipts[0].status, "unknown");
  assert.equal(calls.length, 0);

  assert.equal(
    adapter.audit.snapshot().at(-1).event,
    "PRIVACY_BLOCKED"
  );

  assert.equal(
    adapter.audit.exportJSON().includes("demo@example.com"),
    false
  );
});

test("preserves official argument validation", () => {
  const { prepare, calls } = setup();

  assert.throws(() => prepare(123));
  assert.equal(calls.length, 0);
});

test("preserves official confirmation cancellation", async () => {
  const { registry, prepare, calls } = setup();

  const result = await registry.execute(
    prepare("Cancelled demonstration"),
    async () => false,
    "cancelled"
  );

  assert.equal(result, null);
  assert.equal(calls.length, 0);
});

test("rejects write and irreversible actions", () => {
  for (const effect of ["write", "irreversible"]) {
    assert.throws(() => setup({
      actions: [{
        definition: definition(effect),
        execute: async () => ({})
      }]
    }));
  }
});

test("rejects insecure runtime scopes", () => {
  assert.throws(() => setup({
    scope: {
      base: "http://partner.example",
      network: "demo_network"
    }
  }));
});

test("prevents duplicate adapter registration", () => {
  const { adapter, registry } = setup();

  assert.throws(() => adapter.registerWith(registry));
});

test("exports a valid runtime audit chain", async () => {
  const { registry, prepare, adapter } = setup();

  await registry.execute(
    prepare("Ordinary demonstration"),
    async () => true,
    "audit"
  );

  const report = await verifyAuditLedger(
    adapter.audit.snapshot(),
    adapter.audit.checkpoint()
  );

  assert.equal(report.valid, true);
  assert.equal(report.count, 2);
});
