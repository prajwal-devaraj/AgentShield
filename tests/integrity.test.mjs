import test from "node:test";
import assert from "node:assert/strict";
import {
  sha256,
  verifyIntegrity
} from "../src/security/integrity.mjs";

const encode = value => new TextEncoder().encode(value);

const abcHash =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test("matches the known SHA-256 test vector", async () => {
  assert.equal(await sha256(encode("abc")), abcHash);
});

test("matches the empty content test vector", async () => {
  assert.equal(
    await sha256(encode("")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
});

test("produces deterministic fingerprints", async () => {
  const first = await sha256(encode("AgentShield"));
  const second = await sha256(encode("AgentShield"));

  assert.equal(first, second);
});

test("detects modified content", async () => {
  const report = await verifyIntegrity(
    encode("abcd"),
    abcHash
  );

  assert.equal(report.verified, false);
  assert.equal(report.reason, "INTEGRITY_MISMATCH");
});

test("verifies unchanged content", async () => {
  const report = await verifyIntegrity(
    encode("abc"),
    abcHash
  );

  assert.equal(report.verified, true);
  assert.equal(report.reason, "INTEGRITY_MATCH");
});

test("accepts uppercase hexadecimal fingerprints", async () => {
  const report = await verifyIntegrity(
    encode("abc"),
    abcHash.toUpperCase()
  );

  assert.equal(report.verified, true);
});

test("rejects missing approved baselines", async () => {
  const report = await verifyIntegrity(encode("abc"));

  assert.equal(report.verified, false);
  assert.equal(report.reason, "MISSING_BASELINE");
});

test("rejects malformed fingerprints", async () => {
  const report = await verifyIntegrity(
    encode("abc"),
    "z".repeat(64)
  );

  assert.equal(report.verified, false);
  assert.equal(report.reason, "INVALID_BASELINE");
});

test("rejects unsupported content types", async () => {
  await assert.rejects(
    sha256("abc"),
    TypeError
  );

  const report = await verifyIntegrity("abc", abcHash);

  assert.equal(report.verified, false);
  assert.equal(report.reason, "INVALID_CONTENT");
});

test("detects whitespace modifications", async () => {
  const baseline = await sha256(encode("{}"));

  const report = await verifyIntegrity(
    encode("{} "),
    baseline
  );

  assert.equal(report.verified, false);
});

test("detects binary byte modifications", async () => {
  const baseline = await sha256(
    new Uint8Array([0, 128, 255])
  );

  const report = await verifyIntegrity(
    new Uint8Array([0, 128, 254]),
    baseline
  );

  assert.equal(report.verified, false);
});

test("captures a snapshot before asynchronous hashing", async () => {
  const bytes = encode("abc");
  const pending = sha256(bytes);

  bytes[0] = 0;

  assert.equal(await pending, abcHash);
});
