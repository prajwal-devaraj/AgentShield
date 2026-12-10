import test from "node:test";
import assert from "node:assert/strict";
import {
  createAuditLedger,
  verifyAuditLedger
} from "../src/security/audit-ledger.mjs";

async function setup() {
  const ledger = createAuditLedger({
    clock: () => 1000
  });

  await ledger.append("ACTION_EXECUTED");
  await ledger.append("PRIVACY_BLOCKED");
  await ledger.append("APPROVAL_REQUIRED");

  return ledger;
}

test("verifies an empty ledger", async () => {
  const ledger = createAuditLedger();

  const report = await verifyAuditLedger(
    ledger.snapshot(),
    ledger.checkpoint()
  );

  assert.equal(report.valid, true);
  assert.equal(report.count, 0);
});

test("creates sequential audit records", async () => {
  const ledger = await setup();

  assert.deepEqual(
    ledger.snapshot().map(entry => entry.sequence),
    [1, 2, 3]
  );
});

test("links entries using SHA-256 hashes", async () => {
  const ledger = await setup();
  const entries = ledger.snapshot();

  assert.equal(entries[0].previousHash, "0".repeat(64));
  assert.equal(entries[1].previousHash, entries[0].hash);
  assert.equal(entries[2].previousHash, entries[1].hash);

  assert.equal(
    (await verifyAuditLedger(entries)).valid,
    true
  );
});

test("serializes concurrent audit writes", async () => {
  const ledger = createAuditLedger();

  await Promise.all(
    Array.from({ length: 25 }, () =>
      ledger.append("ACTION_EXECUTED")
    )
  );

  const report = await verifyAuditLedger(
    ledger.snapshot(),
    ledger.checkpoint()
  );

  assert.equal(report.valid, true);
  assert.equal(report.count, 25);
});

test("rejects arbitrary event data", async () => {
  const ledger = createAuditLedger();

  await assert.rejects(
    ledger.append("fictional-confidential-value"),
    TypeError
  );

  assert.equal(ledger.snapshot().length, 0);
});

test("rejects invalid audit timestamps", async () => {
  const ledger = createAuditLedger({
    clock: () => -1
  });

  await assert.rejects(
    ledger.append("ACTION_EXECUTED")
  );
});

test("detects modified audit events", async () => {
  const ledger = await setup();
  const entries = structuredClone(ledger.snapshot());

  entries[1].event = "ACTION_EXECUTED";

  const report = await verifyAuditLedger(entries);

  assert.equal(report.valid, false);
  assert.equal(report.reason, "HASH_MISMATCH");
});

test("detects reordered audit entries", async () => {
  const ledger = await setup();
  const entries = [...ledger.snapshot()].reverse();

  assert.equal(
    (await verifyAuditLedger(entries)).valid,
    false
  );
});

test("detects deleted intermediate entries", async () => {
  const ledger = await setup();
  const entries = [...ledger.snapshot()];

  entries.splice(1, 1);

  assert.equal(
    (await verifyAuditLedger(entries)).valid,
    false
  );
});

test("detects truncation using a trusted checkpoint", async () => {
  const ledger = await setup();
  const entries = ledger.snapshot().slice(0, 2);

  const report = await verifyAuditLedger(
    entries,
    ledger.checkpoint()
  );

  assert.equal(report.reason, "CHECKPOINT_MISMATCH");
});

test("rejects mismatched checkpoint fingerprints", async () => {
  const ledger = await setup();

  const report = await verifyAuditLedger(
    ledger.snapshot(),
    { count: 3, head: "0".repeat(64) }
  );

  assert.equal(report.valid, false);
});

test("protects internal records from external mutations", async () => {
  const ledger = await setup();
  const entries = ledger.snapshot();

  assert.equal(Object.isFrozen(entries), true);
  assert.equal(Object.isFrozen(entries[0]), true);

  assert.throws(() => {
    entries[0].event = "ACTION_FAILED";
  }, TypeError);
});

test("rejects unexpected audit record fields", async () => {
  const ledger = await setup();
  const entries = structuredClone(ledger.snapshot());

  entries[0].password = "fictional-secret";

  assert.equal(
    (await verifyAuditLedger(entries)).valid,
    false
  );
});

test("rejects invalid ledger input", async () => {
  const report = await verifyAuditLedger(null);

  assert.equal(report.reason, "INVALID_LEDGER");
});

test("exports verifiable JSON evidence", async () => {
  const ledger = await setup();
  const exported = JSON.parse(ledger.exportJSON());

  assert.equal(exported.version, 1);

  const report = await verifyAuditLedger(
    exported.entries,
    exported.checkpoint
  );

  assert.equal(report.valid, true);
});

test("enforces bounded ledger capacity", async () => {
  const ledger = createAuditLedger({ capacity: 1 });

  await ledger.append("ACTION_EXECUTED");

  await assert.rejects(
    ledger.append("ACTION_BLOCKED")
  );

  assert.equal(ledger.snapshot().length, 1);
});
