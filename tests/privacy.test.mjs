import test from "node:test";
import assert from "node:assert/strict";
import { inspectPrivacy } from "../src/security/privacy.mjs";

const inspect = value => inspectPrivacy(JSON.stringify(value));

test("preserves ordinary non-sensitive data", () => {
  const input = { room: "garden", nights: 2 };
  const report = inspect(input);

  assert.equal(report.valid, true);
  assert.equal(report.sensitive, false);
  assert.deepEqual(JSON.parse(report.preview), input);
});

test("redacts credential field aliases", () => {
  const report = inspect({
    password: "fictional-password",
    API_KEY: "fictional-key",
    accessToken: "fictional-token"
  });

  const data = JSON.parse(report.preview);

  assert.equal(data.password, "[REDACTED]");
  assert.equal(data.API_KEY, "[REDACTED]");
  assert.equal(data.accessToken, "[REDACTED]");
  assert.equal(report.sensitive, true);
});

test("redacts personal information fields", () => {
  const report = inspect({
    email: "demo@example.com",
    phone_number: "555-0100",
    passportNumber: "DEMO123"
  });

  assert.ok(
    Object.values(JSON.parse(report.preview))
      .every(value => value === "[REDACTED]")
  );
});

test("inspects nested objects and arrays", () => {
  const report = inspect({
    users: [{
      profile: { password: "fictional-secret" }
    }]
  });

  assert.equal(
    JSON.parse(report.preview).users[0].profile.password,
    "[REDACTED]"
  );
});

test("detects email addresses inside text", () => {
  const report = inspect({
    message: "Contact demo@example.com"
  });

  assert.equal(
    JSON.parse(report.preview).message,
    "[REDACTED]"
  );

  assert.ok(report.findings.some(
    item => item.code === "EMAIL_PATTERN"
  ));
});

test("detects formatted SSN patterns", () => {
  const report = inspect({
    message: "Example 000-00-0000"
  });

  assert.ok(report.findings.some(
    item => item.code === "SSN_PATTERN"
  ));
});

test("detects bearer credentials", () => {
  const report = inspect({
    message: "Bearer fictional-token"
  });

  assert.equal(
    JSON.parse(report.preview).message,
    "[REDACTED]"
  );
});

test("omits sensitive information in property names", () => {
  const report = inspect({
    "demo@example.com": "private"
  });

  assert.equal(report.preview, "{}");
  assert.equal(report.sensitive, true);
});

test("redacts complete sensitive objects", () => {
  const report = inspect({
    credentials: { user: "demo", key: "fictional" }
  });

  assert.equal(
    JSON.parse(report.preview).credentials,
    "[REDACTED]"
  );
});

test("handles prototype-related property names safely", () => {
  const report = inspectPrivacy(
    '{"__proto__":{"polluted":true}}'
  );

  assert.equal(report.valid, true);
  assert.equal({}.polluted, undefined);
});

test("rejects malformed JSON", () => {
  const report = inspectPrivacy("{");

  assert.equal(report.valid, false);
  assert.equal(report.reason, "INVALID_JSON");
  assert.equal(report.preview, null);
});

test("rejects non-string payloads", () => {
  assert.equal(
    inspectPrivacy(null).reason,
    "INVALID_INPUT"
  );
});

test("rejects oversized ASCII payloads", () => {
  assert.equal(
    inspectPrivacy("x".repeat(65537)).reason,
    "PAYLOAD_TOO_LARGE"
  );
});

test("enforces UTF-8 byte limits", () => {
  const report = inspect({
    text: "\u20AC".repeat(30000)
  });

  assert.equal(report.reason, "PAYLOAD_TOO_LARGE");
});

test("rejects excessive nesting", () => {
  const raw = "[".repeat(40) + "0" + "]".repeat(40);

  assert.equal(
    inspectPrivacy(raw).reason,
    "INSPECTION_LIMIT_EXCEEDED"
  );
});

test("does not modify input or expose detected secrets", () => {
  const raw = '{"password":"fictional-secret"}';
  const original = raw;
  const report = inspectPrivacy(raw);

  assert.equal(raw, original);
  assert.equal(
    JSON.stringify(report).includes("fictional-secret"),
    false
  );
});

test("rejects excessive node counts", () => {
  const report = inspect(Array(10001).fill(0));

  assert.equal(
    report.reason,
    "INSPECTION_LIMIT_EXCEEDED"
  );
});

test("rejects malformed Unicode input", () => {
  assert.equal(
    inspectPrivacy('"\ud800"').reason,
    "INVALID_INPUT"
  );
});
