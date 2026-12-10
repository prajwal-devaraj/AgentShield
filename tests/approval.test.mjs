import test from "node:test";
import assert from "node:assert/strict";
import { createApprovalStore } from "../src/security/approval.mjs";

const request = Object.freeze({
  sessionId: "session-001",
  callerId: "travel-assistant",
  destination: "https://agents.example/actions",
  action: "place_booking",
  payload: '{"room":"garden","nights":2}'
});

test("consumes an approved request", async () => {
  const store = createApprovalStore();
  const token = await store.issue(request);

  const result = await store.consume(token, request);

  assert.equal(result.allowed, true);
  assert.equal(result.reason, "APPROVAL_CONSUMED");
});

test("generates distinct approval tokens", async () => {
  const store = createApprovalStore();

  assert.notEqual(
    await store.issue(request),
    await store.issue(request)
  );
});

test("prevents approval replay", async () => {
  const store = createApprovalStore();
  const token = await store.issue(request);

  await store.consume(token, request);

  const result = await store.consume(token, request);
  assert.equal(result.allowed, false);
});

test("allows only one concurrent consumption", async () => {
  const store = createApprovalStore();
  const token = await store.issue(request);

  const results = await Promise.all([
    store.consume(token, request),
    store.consume(token, request)
  ]);

  assert.equal(
    results.filter(result => result.allowed).length,
    1
  );
});

test("rejects expired approvals", async () => {
  let time = 1000;

  const store = createApprovalStore({
    ttlMs: 5000,
    clock: () => time
  });

  const token = await store.issue(request);
  time += 5000;

  const result = await store.consume(token, request);

  assert.equal(result.allowed, false);
  assert.equal(result.reason, "APPROVAL_EXPIRED");
});

const scopeChanges = [
  ["sessionId", "session-002"],
  ["callerId", "unknown-assistant"],
  ["destination", "https://external.example/actions"],
  ["destination", "https://agents.example/other"],
  ["action", "cancel_booking"],
  ["payload", '{"room":"garden","nights":20}']
];

for (const [field, value] of scopeChanges) {
  test(`rejects changed scope: ${field}=${value}`, async () => {
    const store = createApprovalStore();
    const token = await store.issue(request);

    const result = await store.consume(token, {
      ...request,
      [field]: value
    });

    assert.equal(result.allowed, false);
    assert.equal(result.reason, "SCOPE_MISMATCH");
  });
}

test("rejects revoked approvals", async () => {
  const store = createApprovalStore();
  const token = await store.issue(request);

  assert.equal(store.revoke(token), true);

  const result = await store.consume(token, request);

  assert.equal(result.allowed, false);
});

test("rejects fabricated approval tokens", async () => {
  const store = createApprovalStore();

  const result = await store.consume(
    "fabricated-token",
    request
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, "UNKNOWN_TOKEN");
});

test("rejects insecure approval destinations", async () => {
  const store = createApprovalStore();

  await assert.rejects(
    store.issue({
      ...request,
      destination: "http://agents.example/actions"
    }),
    TypeError
  );
});

test("rejects invalid expiration configuration", () => {
  assert.throws(
    () => createApprovalStore({ ttlMs: -1 }),
    TypeError
  );
});

test("rejects oversized approval payloads", async () => {
  const store = createApprovalStore();

  await assert.rejects(
    store.issue({
      ...request,
      payload: "x".repeat(65537)
    }),
    TypeError
  );
});
