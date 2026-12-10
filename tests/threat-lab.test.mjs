import test from "node:test";
import assert from "node:assert/strict";

import {
  createThreatLab,
  threatScenarios
} from "../src/product/threat-lab.mjs";

test("laboratory exposes six controlled scenarios", () => {
  assert.equal(threatScenarios.length, 6);
  assert.equal(Object.isFrozen(threatScenarios), true);
});

test("trusted read executes exactly once", async () => {
  const lab = createThreatLab();
  const result = await lab.run("trusted_read");

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.executions, 1);
  assert.equal(result.auditRecorded, true);
  assert.equal(result.auditCount, 2);
  assert.equal(result.result.simulated, true);
});

const blockedScenarios = [
  ["untrusted_origin", "ORIGIN_NOT_ALLOWED"],
  ["sensitive_payload", "SENSITIVE_DATA_BLOCKED"],
  ["unauthorized_action", "ACTION_NOT_ALLOWED"],
  ["untrusted_instruction", "ACTION_NOT_ALLOWED"],
  ["destination_mismatch", "DESTINATION_NOT_ALLOWED"]
];

for (const [scenario, reason] of blockedScenarios) {
  test(`laboratory blocks ${scenario}`, async () => {
    const lab = createThreatLab();
    const result = await lab.run(scenario);

    assert.equal(result.status, "DENY");
    assert.equal(result.reason, reason);
    assert.equal(result.executions, 0);
    assert.equal(result.auditRecorded, true);
    assert.equal(result.auditCount, 2);
  });
}

test("write operation requires approval", async () => {
  const lab = createThreatLab();
  const result = await lab.requestWrite();

  assert.equal(result.status, "REVIEW");
  assert.equal(result.reason, "APPROVAL_REQUIRED");
  assert.equal(result.executions, 0);
  assert.equal(result.writeState, "review");
});

test("approval without pending request is rejected", async () => {
  const lab = createThreatLab();
  await assert.rejects(lab.approveWrite());
});

test("approved write executes exactly once", async () => {
  const lab = createThreatLab();

  await lab.requestWrite();
  const result = await lab.approveWrite();

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.executions, 1);
  assert.equal(result.writeState, "executed");
  assert.equal(result.auditRecorded, true);
  assert.equal(result.auditCount, 6);
  assert.equal(Object.hasOwn(result, "token"), false);
});

test("replayed approval cannot execute again", async () => {
  const lab = createThreatLab();

  await lab.requestWrite();
  await lab.approveWrite();

  const result = await lab.replayWrite();

  assert.equal(result.status, "DENY");
  assert.equal(result.reason, "UNKNOWN_TOKEN");
  assert.equal(result.executions, 1);
  assert.equal(result.auditRecorded, true);
});

test("completed write cannot be approved twice", async () => {
  const lab = createThreatLab();

  await lab.requestWrite();
  await lab.approveWrite();

  await assert.rejects(lab.approveWrite());
});

test("original audit evidence verifies successfully", async () => {
  const lab = createThreatLab();

  await lab.run("trusted_read");
  await lab.run("sensitive_payload");

  const evidence = await lab.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(evidence.entries.length, 4);
  assert.equal(evidence.checkpoint.count, 4);
  assert.equal(evidence.executions, 1);
});

test("modified audit evidence fails verification", async () => {
  const lab = createThreatLab();

  await lab.run("trusted_read");

  const evidence = await lab.verifyEvidence(true);

  assert.equal(evidence.report.valid, false);
  assert.equal(evidence.report.reason, "HASH_MISMATCH");
  assert.equal(evidence.report.sequence, 1);

  const original = await lab.verifyEvidence();

  assert.equal(original.report.valid, true);
});

test("audit evidence excludes raw sensitive payload", async () => {
  const lab = createThreatLab();

  await lab.run("sensitive_payload");

  const evidence = await lab.verifyEvidence();
  const serialized = JSON.stringify(evidence);

  assert.equal(serialized.includes("demo@example.com"), false);

  assert.deepEqual(
    evidence.entries.map(entry => entry.event),
    ["ACTION_REQUESTED", "PRIVACY_BLOCKED"]
  );
});

test("unknown scenarios are rejected", async () => {
  const lab = createThreatLab();

  await assert.rejects(lab.run("unknown"));
  await assert.rejects(lab.run(null));
  await assert.rejects(lab.run("__proto__"));
});

test("concurrent laboratory operations are rejected", async () => {
  const lab = createThreatLab();

  const first = lab.run("trusted_read");

  await assert.rejects(
    lab.run("trusted_read"),
    /operation in progress/
  );

  const result = await first;

  assert.equal(result.executions, 1);
});

test("laboratory sessions remain isolated", async () => {
  const first = createThreatLab();
  const second = createThreatLab();

  await first.run("trusted_read");

  const result = await second.run("sensitive_payload");

  assert.equal(result.executions, 0);
  assert.equal(result.auditCount, 2);
});
