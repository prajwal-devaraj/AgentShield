import test from "node:test";
import assert from "node:assert/strict";
import {
  createBaseline,
  verifyResource
} from "../src/security/baseline.mjs";

const url = "https://agents.example/network.json";
const bytes = new TextEncoder().encode("AgentShield");

test("creates an immutable resource baseline", async () => {
  const baseline = await createBaseline(url, bytes);

  assert.equal(baseline.resource, url);
  assert.equal(baseline.algorithm, "SHA-256");
  assert.equal(baseline.fingerprint.length, 64);
  assert.equal(Object.isFrozen(baseline), true);
});

test("verifies an approved resource", async () => {
  const baseline = await createBaseline(url, bytes);
  const report = await verifyResource(url, bytes, baseline);

  assert.equal(report.verified, true);
});

test("rejects baseline reuse across origins", async () => {
  const baseline = await createBaseline(url, bytes);

  const report = await verifyResource(
    "https://external.example/network.json",
    bytes,
    baseline
  );

  assert.equal(report.verified, false);
  assert.equal(report.reason, "RESOURCE_MISMATCH");
});

test("rejects baseline reuse across resource paths", async () => {
  const baseline = await createBaseline(url, bytes);

  const report = await verifyResource(
    "https://agents.example/other.json",
    bytes,
    baseline
  );

  assert.equal(report.reason, "RESOURCE_MISMATCH");
});

test("rejects changed query parameters", async () => {
  const baseline = await createBaseline(url, bytes);

  const report = await verifyResource(
    url + "?version=2",
    bytes,
    baseline
  );

  assert.equal(report.reason, "RESOURCE_MISMATCH");
});

test("normalizes equivalent HTTPS resource URLs", async () => {
  const baseline = await createBaseline(
    "https://AGENTS.example:443/network.json",
    bytes
  );

  const report = await verifyResource(url, bytes, baseline);
  assert.equal(report.verified, true);
});

test("rejects insecure resource URLs", async () => {
  await assert.rejects(
    createBaseline("http://agents.example/network.json", bytes),
    TypeError
  );
});

test("rejects credentials in resource URLs", async () => {
  await assert.rejects(
    createBaseline("https://user@agents.example/network.json", bytes),
    TypeError
  );
});

test("rejects unsupported baseline algorithms", async () => {
  const baseline = await createBaseline(url, bytes);

  const report = await verifyResource(url, bytes, {
    ...baseline,
    algorithm: "MD5"
  });

  assert.equal(report.reason, "INVALID_BASELINE");
});

test("rejects resources without an approved baseline", async () => {
  const report = await verifyResource(url, bytes);

  assert.equal(report.verified, false);
  assert.equal(report.reason, "MISSING_BASELINE");
});

test("detects modified approved resources", async () => {
  const baseline = await createBaseline(url, bytes);
  const modified = new TextEncoder().encode("Modified");

  const report = await verifyResource(url, modified, baseline);

  assert.equal(report.verified, false);
  assert.equal(report.reason, "INTEGRITY_MISMATCH");
});

test("rejects unsupported baseline versions", async () => {
  const baseline = await createBaseline(url, bytes);

  const report = await verifyResource(url, bytes, {
    ...baseline,
    version: 2
  });

  assert.equal(report.reason, "INVALID_BASELINE");
});
