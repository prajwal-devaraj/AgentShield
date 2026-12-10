import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePeer } from "../src/security/peer-policy.mjs";

const trusted = ["https://trusted.example"];

test("allows an explicitly approved origin", () => {
  assert.equal(
    evaluatePeer("https://trusted.example/agent", trusted).allowed,
    true
  );
});

test("denies unknown origins", () => {
  assert.equal(
    evaluatePeer("https://unknown.example", trusted).allowed,
    false
  );
});

test("denies unencrypted connections", () => {
  assert.equal(
    evaluatePeer("http://trusted.example", trusted).reason,
    "INSECURE_PROTOCOL"
  );
});

test("rejects deceptive domain names", () => {
  assert.equal(
    evaluatePeer("https://trusted.example.attacker.example", trusted).allowed,
    false
  );
});

test("rejects malformed destinations", () => {
  assert.equal(
    evaluatePeer("invalid-url", trusted).reason,
    "INVALID_DESTINATION"
  );
});

test("rejects embedded credentials", () => {
  assert.equal(
    evaluatePeer("https://user:password@trusted.example", trusted).reason,
    "EMBEDDED_CREDENTIALS"
  );
});

test("denies access when no origins are approved", () => {
  assert.equal(
    evaluatePeer("https://trusted.example").allowed,
    false
  );
});

test("rejects unapproved ports", () => {
  assert.equal(
    evaluatePeer("https://trusted.example:8443", trusted).allowed,
    false
  );
});

test("rejects string-based allowlists", () => {
  assert.equal(
    evaluatePeer(
      "https://trusted.example",
      "https://trusted.example.attacker.example"
    ).reason,
    "INVALID_POLICY"
  );
});

test("rejects null policies", () => {
  assert.equal(
    evaluatePeer("https://trusted.example", null).reason,
    "INVALID_POLICY"
  );
});

test("rejects object-based policies", () => {
  assert.equal(
    evaluatePeer("https://trusted.example", {}).reason,
    "INVALID_POLICY"
  );
});

test("rejects non-string destinations", () => {
  assert.equal(
    evaluatePeer(null, trusted).reason,
    "INVALID_DESTINATION"
  );
});

test("normalizes the default HTTPS port", () => {
  assert.equal(
    evaluatePeer("https://trusted.example:443", trusted).allowed,
    true
  );
});

test("rejects deceptive user information", () => {
  assert.equal(
    evaluatePeer("https://trusted.example@attacker.example", trusted).allowed,
    false
  );
});
