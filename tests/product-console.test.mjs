import test from "node:test";
import assert from "node:assert/strict";

import {
  runSecurityCheck,
  getCapabilities,
  inspectPrivacyText
} from "../src/product/security-console.mjs";

const run = async (action, scenario) =>
  (await runSecurityCheck(action, scenario)).report;

test("product validates a valid manifest", async () => {
  assert.equal(
    (await run("inspect_manifest", "valid")).valid,
    true
  );
});

test("product rejects a malformed manifest", async () => {
  assert.equal(
    (await run("inspect_manifest", "malformed")).valid,
    false
  );
});

test("product enforces peer policy", async () => {
  assert.equal(
    (await run("evaluate_peer", "trusted")).allowed,
    true
  );

  for (const scenario of ["untrusted", "insecure"]) {
    assert.equal(
      (await run("evaluate_peer", scenario)).allowed,
      false
    );
  }
});

test("product detects fictional sensitive data", async () => {
  assert.equal(
    (await run("inspect_privacy", "safe")).sensitive,
    false
  );

  assert.equal(
    (await run("inspect_privacy", "sensitive")).sensitive,
    true
  );
});

test("privacy reports omit raw input and previews", () => {
  const report = inspectPrivacyText(
    '{"email":"demo@example.com"}'
  );

  assert.equal(Object.hasOwn(report, "preview"), false);
  assert.equal(
    JSON.stringify(report).includes("demo@example.com"),
    false
  );
});

test("product verifies resource integrity", async () => {
  assert.equal(
    (await run("verify_integrity", "unchanged")).verified,
    true
  );

  assert.equal(
    (await run("verify_integrity", "modified")).verified,
    false
  );
});

test("product detects audit tampering", async () => {
  assert.equal(
    (await run("verify_audit", "original")).valid,
    true
  );

  assert.equal(
    (await run("verify_audit", "tampered")).valid,
    false
  );
});

test("product rejects unsupported operations", async () => {
  assert.equal(
    (await runSecurityCheck("unknown", "test")).ok,
    false
  );

  assert.equal(
    (await runSecurityCheck("verify_audit", "unknown")).ok,
    false
  );

  assert.equal(getCapabilities().externalRequests, false);
});
