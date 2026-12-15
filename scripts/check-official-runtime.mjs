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

const { registerActions: registerProductActions } =
  await import("../src/product/agent-actions.mjs");

function setupProduct() {
  const registry = new ActionRegistry();

  const productScope = Object.freeze({
    base: "https://agentshield.example",
    network: "agentshield"
  });

  const refs = new Map();

  registerProductActions({
    register(definition) {
      const ref = registry.register(
        productScope,
        definition
      );

      refs.set(definition.name, ref);
    }
  });

  function prepare(name, args) {
    return registry.prepare({
      kind: "action",
      action: refs.get(name),
      arguments: args
    });
  }

  async function execute(name, args) {
    const receipts = await registry.execute(
      prepare(name, args),
      async () => true,
      globalThis.crypto.randomUUID()
    );

    assert.equal(receipts.length, 1);
    assert.equal(receipts[0].status, "succeeded");

    return receipts[0].result;
  }

  return {
    registry,
    productScope,
    prepare,
    execute
  };
}

test("official registry exposes six product actions", () => {
  const { registry, productScope } = setupProduct();
  const catalog = registry.catalog(productScope);

  assert.equal(catalog.length, 6);

  for (const action of catalog) {
    assert.equal(action.effect, "read");
    assert.equal(action.availability, "local-only");
  }
});

test("official runtime validates product manifests", async () => {
  const { execute } = setupProduct();

  for (const [scenario, expected] of [
    ["valid", true],
    ["malformed", false]
  ]) {
    const result = await execute(
      "inspect_manifest",
      { scenario }
    );

    assert.equal(result.ok, true);
    assert.equal(result.report.valid, expected);
  }
});

test("official runtime enforces product peer decisions", async () => {
  const { execute } = setupProduct();

  for (const [scenario, expected] of [
    ["trusted", true],
    ["untrusted", false],
    ["insecure", false]
  ]) {
    const result = await execute(
      "evaluate_peer",
      { scenario }
    );

    assert.equal(result.report.allowed, expected);
  }
});

test("official runtime executes privacy inspections", async () => {
  const { execute } = setupProduct();

  for (const [scenario, expected] of [
    ["safe", false],
    ["sensitive", true]
  ]) {
    const result = await execute(
      "inspect_privacy",
      { scenario }
    );

    assert.equal(result.report.valid, true);
    assert.equal(result.report.sensitive, expected);

    assert.equal(
      JSON.stringify(result).includes("demo@example.com"),
      false
    );
  }
});

test("official runtime verifies resource integrity", async () => {
  const { execute } = setupProduct();

  for (const [scenario, expected] of [
    ["unchanged", true],
    ["modified", false]
  ]) {
    const result = await execute(
      "verify_integrity",
      { scenario }
    );

    assert.equal(result.report.verified, expected);
  }
});

test("official runtime detects audit tampering", async () => {
  const { execute } = setupProduct();

  const original = await execute(
    "verify_audit",
    { scenario: "original" }
  );

  const tampered = await execute(
    "verify_audit",
    { scenario: "tampered" }
  );

  assert.equal(original.report.valid, true);
  assert.equal(tampered.report.valid, false);
  assert.equal(tampered.report.reason, "HASH_MISMATCH");
});

test("official runtime reports product capabilities", async () => {
  const { execute } = setupProduct();
  const result = await execute("get_capabilities", {});

  assert.equal(result.product, "AgentShield");
  assert.equal(result.externalRequests, false);
  assert.equal(result.policyChanges, false);
  assert.equal(result.irreversibleActions, false);
});

test("official registry rejects malformed product arguments", () => {
  const { prepare } = setupProduct();

  assert.throws(() =>
    prepare("inspect_privacy", { scenario: 123 })
  );

  assert.throws(() =>
    prepare("inspect_privacy", {})
  );
});

test("official runtime preserves product cancellation", async () => {
  const { registry, prepare } = setupProduct();

  const result = await registry.execute(
    prepare("verify_audit", { scenario: "original" }),
    async () => false,
    "cancelled-product-check"
  );

  assert.equal(result, null);
});

const { registerPartnerActions } =
  await import("../src/product/partner-agent-actions.mjs");

const { createPartnerSession } =
  await import("../src/product/partner-session.mjs");

const { registerActions: registerServiceDeskBridge } =
  await import("../partner-source/bridge/bridge-actions.js");

function setupPartnerRuntime({
  transformResponse = value => value,
  failTransport = false
} = {}) {
  const registry = new ActionRegistry();

  const productScope = Object.freeze({
    base: "https://agentshield.example",
    network: "agentshield"
  });

  const remoteActions = new Map();
  const refs = new Map();

  let executions = 0;

  registerServiceDeskBridge({
    register(definition) {
      remoteActions.set(definition.name, definition);
    }
  });

  const session = createPartnerSession({
    callerOrigin: "http://127.0.0.1:8093",

    createClient() {
      return {
        async connect() {},

        async request(type, payload) {
          if (type === "catalog") {
            return [...remoteActions.values()].map(action => ({
              name: action.name,
              effect: action.effect,
              availability: action.availability
            }));
          }

          assert.equal(type, "execute");

          const action = remoteActions.get(payload.name);

          assert.ok(action);
          assert.equal(action.effect, "read");

          executions++;

          if (failTransport) {
            throw new Error("Simulated transport failure");
          }

          const result = await action.execute(payload.args);

          return transformResponse(result);
        },

        dispose() {}
      };
    }
  });

  const actions = {
    register(definition) {
      refs.set(
        definition.name,
        registry.register(productScope, definition)
      );
    }
  };

  registerProductActions(actions);
  registerPartnerActions(actions, () => session);

  function prepare(name, args) {
    return registry.prepare({
      kind: "action",
      action: refs.get(name),
      arguments: args
    });
  }

  async function execute(name, args, confirm = true) {
    return registry.execute(
      prepare(name, args),
      async () => confirm,
      crypto.randomUUID()
    );
  }

  return {
    registry,
    productScope,
    session,
    prepare,
    execute,
    executions: () => executions
  };
}

test("official registry exposes all eight local actions", () => {
  const s = setupPartnerRuntime();
  const catalog = s.registry.catalog(s.productScope);

  assert.equal(catalog.length, 8);

  for (const action of catalog) {
    assert.equal(action.effect, "read");
    assert.equal(action.availability, "local-only");
  }

  assert.ok(catalog.some(
    action => action.name === "list_partner_services"
  ));

  assert.ok(catalog.some(
    action => action.name === "get_partner_service_status"
  ));
});

test("official runtime retrieves actual ServiceDesk directory", async () => {
  const s = setupPartnerRuntime();

  const receipts = await s.execute(
    "list_partner_services", {}
  );

  assert.equal(receipts.length, 1);
  assert.equal(receipts[0].status, "succeeded");

  const result = receipts[0].result;

  assert.equal(result.source, "ServiceDesk");
  assert.equal(result.fictional, true);
  assert.equal(result.auditRecorded, true);
  assert.equal(result.services.length, 3);
  assert.equal(s.executions(), 1);
});

test("official runtime retrieves actual service status", async () => {
  const s = setupPartnerRuntime();

  const receipts = await s.execute(
    "get_partner_service_status",
    { service: "payment" }
  );

  assert.equal(receipts[0].status, "succeeded");
  assert.equal(receipts[0].result.service.id, "payment");
  assert.equal(receipts[0].result.service.status, "degraded");
  assert.equal(receipts[0].result.auditRecorded, true);
});

test("official registry rejects malformed partner arguments", () => {
  const s = setupPartnerRuntime();

  assert.throws(() => s.prepare(
    "get_partner_service_status",
    { service: 123 }
  ));

  assert.throws(() => s.prepare(
    "get_partner_service_status", {}
  ));

  assert.throws(() => s.prepare(
    "list_partner_services", { extra: true }
  ));

  assert.equal(s.executions(), 0);
});

test("cancelled partner action never reaches remote handler", async () => {
  const s = setupPartnerRuntime();

  const result = await s.execute(
    "list_partner_services", {}, false
  );

  assert.equal(result, null);
  assert.equal(s.executions(), 0);

  const evidence = await s.session.verifyEvidence();

  assert.equal(evidence.clientCreations, 0);
  assert.equal(evidence.entries.length, 0);
});

test("official runtime rejects malformed partner response", async () => {
  const s = setupPartnerRuntime({
    transformResponse: result => ({
      ...result,
      source: "Unverified"
    })
  });

  const receipts = await s.execute(
    "list_partner_services", {}
  );

  assert.notEqual(receipts[0].status, "succeeded");

  const evidence = await s.session.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(s.executions(), 1);

  assert.equal(evidence.entries.some(
    item => item.event === "ACTION_EXECUTED"
  ), false);
});

test("official runtime does not retry failed partner execution", async () => {
  const s = setupPartnerRuntime({
    failTransport: true
  });

  const receipts = await s.execute(
    "list_partner_services", {}
  );

  assert.notEqual(receipts[0].status, "succeeded");
  assert.equal(s.executions(), 1);

  const evidence = await s.session.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(evidence.inFlight, false);

  assert.equal(evidence.entries.some(
    item => item.event === "ACTION_EXECUTED"
  ), false);
});

test("official runtime shares verified partner audit evidence", async () => {
  const s = setupPartnerRuntime();

  const first = await s.execute(
    "list_partner_services", {}
  );

  const second = await s.execute(
    "get_partner_service_status",
    { service: "identity" }
  );

  assert.equal(first[0].status, "succeeded");
  assert.equal(second[0].status, "succeeded");

  const evidence = await s.session.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(evidence.clientCreations, 2);
  assert.equal(evidence.inFlight, false);

  assert.deepEqual(
    evidence.entries.map(item => item.event),
    [
      "ACTION_REQUESTED",
      "ACTION_EXECUTED",
      "ACTION_REQUESTED",
      "ACTION_EXECUTED"
    ]
  );
});
