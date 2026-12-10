import test from "node:test";
import assert from "node:assert/strict";
import {
  createAuditedGateway
} from "../src/security/audited-gateway.mjs";
import {
  verifyAuditLedger
} from "../src/security/audit-ledger.mjs";

const destination = "https://agents.example/actions";

const read = Object.freeze({
  destination,
  action: "search_rooms",
  payload: '{"nights":2}'
});

const write = Object.freeze({
  ...read,
  action: "place_booking"
});

function setup(options = {}) {
  const calls = [];

  const gateway = createAuditedGateway({
    sessionId: "audit-session",
    callerId: "travel-assistant",
    rules: [
      { destination, action: "search_rooms", effect: "read" },
      { destination, action: "place_booking", effect: "write" }
    ],
    execute: async scope => {
      calls.push(scope);
      return { completed: true };
    },
    ...options
  });

  return { ...gateway, calls };
}

const events = audit =>
  audit.snapshot().map(entry => entry.event);

test("records successful action execution", async () => {
  const { agent, audit, calls } = setup();

  const result = await agent.dispatch(read);

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.auditRecorded, true);
  assert.equal(calls.length, 1);

  assert.deepEqual(events(audit), [
    "ACTION_REQUESTED",
    "ACTION_EXECUTED"
  ]);
});

test("records blocked unauthorized actions", async () => {
  const { agent, audit, calls } = setup();

  await agent.dispatch({
    ...read,
    action: "delete_records"
  });

  assert.equal(calls.length, 0);
  assert.equal(events(audit).at(-1), "ACTION_BLOCKED");
});

test("records privacy violations without storing secrets", async () => {
  const { agent, audit, calls } = setup();

  await agent.dispatch({
    ...read,
    payload: '{"password":"fictional-secret"}'
  });

  assert.equal(calls.length, 0);
  assert.equal(events(audit).at(-1), "PRIVACY_BLOCKED");

  assert.equal(
    audit.exportJSON().includes("fictional-secret"),
    false
  );
});

test("records requests requiring human approval", async () => {
  const { agent, audit, calls } = setup();

  const result = await agent.dispatch(write);

  assert.equal(result.status, "REVIEW");
  assert.equal(calls.length, 0);
  assert.equal(events(audit).at(-1), "APPROVAL_REQUIRED");
});

test("records approval issuance and execution", async () => {
  const { agent, control, audit, calls } = setup();

  const token = await control.approve(write);
  const result = await agent.dispatch(write, token);

  assert.equal(result.status, "EXECUTED");
  assert.equal(calls.length, 1);

  assert.deepEqual(events(audit), [
    "APPROVAL_REQUESTED",
    "APPROVAL_ISSUED",
    "ACTION_REQUESTED",
    "ACTION_EXECUTED"
  ]);

  assert.equal(audit.exportJSON().includes(token), false);
});

test("records rejected approval tokens", async () => {
  const { agent, audit, calls } = setup();

  await agent.dispatch(write, "fabricated-token");

  assert.equal(calls.length, 0);
  assert.equal(events(audit).at(-1), "APPROVAL_REJECTED");
});

test("records approval revocation", async () => {
  const { agent, control, audit, calls } = setup();

  const token = await control.approve(write);
  const result = await control.revoke(token);

  assert.equal(result.revoked, true);
  assert.equal(result.auditRecorded, true);
  assert.equal(events(audit).at(-1), "APPROVAL_REVOKED");

  assert.equal(
    (await agent.dispatch(write, token)).status,
    "DENY"
  );

  assert.equal(calls.length, 0);
});

test("records execution failure without leaking error details", async () => {
  const { agent, audit } = setup({
    execute: async () => {
      throw new Error("fictional-private-error");
    }
  });

  const result = await agent.dispatch(read);

  assert.equal(result.status, "FAILED");
  assert.equal(events(audit).at(-1), "ACTION_FAILED");

  assert.equal(
    audit.exportJSON().includes("fictional-private-error"),
    false
  );
});

test("maintains a valid chain under concurrent requests", async () => {
  const { agent, audit } = setup();

  await Promise.all(
    Array.from({ length: 10 }, () =>
      agent.dispatch(read)
    )
  );

  const report = await verifyAuditLedger(
    audit.snapshot(),
    audit.checkpoint()
  );

  assert.equal(report.valid, true);
  assert.equal(report.count, 20);
});

test("does not expose privileged controls to the agent", () => {
  const { agent, audit } = setup();

  assert.deepEqual(Object.keys(agent), ["dispatch"]);
  assert.equal(agent.approve, undefined);
  assert.equal(agent.revoke, undefined);
  assert.equal(audit.append, undefined);
  assert.equal(Object.isFrozen(agent), true);
});

test("blocks new actions when audit logging is unavailable", async () => {
  const { agent, calls } = setup({
    auditOptions: { capacity: 2 }
  });

  await agent.dispatch(read);

  const result = await agent.dispatch(read);

  assert.equal(result.reason, "AUDIT_UNAVAILABLE");
  assert.equal(result.auditRecorded, false);
  assert.equal(calls.length, 1);
});

test("preserves execution outcome if final audit write fails", async () => {
  const { agent, calls } = setup({
    auditOptions: { capacity: 1 }
  });

  const result = await agent.dispatch(read);

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.auditRecorded, false);
  assert.equal(calls.length, 1);
});

test("rejects approval when issuance cannot be audited", async () => {
  const { control, audit } = setup({
    auditOptions: { capacity: 1 }
  });

  await assert.rejects(control.approve(write));

  assert.deepEqual(events(audit), [
    "APPROVAL_REQUESTED"
  ]);
});

test("exports independently verifiable audit records", async () => {
  const { agent, audit } = setup();

  await agent.dispatch(read);

  const exported = JSON.parse(audit.exportJSON());

  const report = await verifyAuditLedger(
    exported.entries,
    audit.checkpoint()
  );

  assert.equal(report.valid, true);
  assert.equal(report.count, 2);
});
