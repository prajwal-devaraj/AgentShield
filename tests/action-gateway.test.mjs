import test from "node:test";
import assert from "node:assert/strict";
import { createActionGateway } from "../src/security/action-gateway.mjs";

const destination = "https://agents.example/actions";
const partner = "https://partner.example/actions";

const booking = Object.freeze({
  destination,
  action: "place_booking",
  payload: '{"room":"garden","nights":2}'
});

const search = {
  ...booking,
  action: "search_rooms"
};

function setup(options = {}) {
  const calls = [];

  const gateway = createActionGateway({
    sessionId: "session-001",
    callerId: "travel-assistant",
    rules: [
      { destination, action: "search_rooms", effect: "read" },
      { destination, action: "place_booking", effect: "write" },
      {
        destination: partner,
        action: "place_booking",
        effect: "write"
      }
    ],
    execute: async scope => {
      calls.push(scope);
      return { completed: true };
    },
    ...options
  });

  return { gateway, calls };
}

test("executes authorized read actions", async () => {
  const { gateway, calls } = setup();

  assert.equal((await gateway.dispatch(search)).status, "EXECUTED");
  assert.equal(calls.length, 1);
});

test("holds write actions for approval", async () => {
  const { gateway, calls } = setup();

  assert.equal((await gateway.dispatch(booking)).status, "REVIEW");
  assert.equal(calls.length, 0);
});

test("executes explicitly approved write actions", async () => {
  const { gateway, calls } = setup();
  const token = await gateway.approve(booking);

  assert.equal(
    (await gateway.dispatch(booking, token)).status,
    "EXECUTED"
  );

  assert.equal(calls.length, 1);
});

test("blocks replayed approvals", async () => {
  const { gateway, calls } = setup();
  const token = await gateway.approve(booking);

  await gateway.dispatch(booking, token);

  assert.equal(
    (await gateway.dispatch(booking, token)).status,
    "DENY"
  );

  assert.equal(calls.length, 1);
});

test("blocks unauthorized destinations", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch({
    ...booking,
    destination: "https://external.example/actions"
  });

  assert.equal(result.status, "DENY");
  assert.equal(calls.length, 0);
});

test("blocks unapproved paths on trusted origins", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch({
    ...search,
    destination: "https://agents.example/other"
  });

  assert.equal(result.reason, "DESTINATION_NOT_ALLOWED");
  assert.equal(calls.length, 0);
});

test("rejects fabricated approval claims", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch({
    ...booking,
    approved: true,
    effect: "read"
  }, "fake-token");

  assert.equal(result.status, "DENY");
  assert.equal(calls.length, 0);
});

test("blocks changes to approved arguments", async () => {
  const { gateway, calls } = setup();
  const token = await gateway.approve(booking);

  const result = await gateway.dispatch({
    ...booking,
    payload: '{"room":"garden","nights":20}'
  }, token);

  assert.equal(result.reason, "SCOPE_MISMATCH");
  assert.equal(calls.length, 0);
});

test("blocks approval reuse at another authorized origin", async () => {
  const { gateway, calls } = setup();
  const token = await gateway.approve(booking);

  const result = await gateway.dispatch({
    ...booking,
    destination: partner
  }, token);

  assert.equal(result.reason, "SCOPE_MISMATCH");
  assert.equal(calls.length, 0);
});

test("blocks expired approval tokens", async () => {
  let time = 1000;

  const { gateway, calls } = setup({
    approvalOptions: {
      ttlMs: 5000,
      clock: () => time
    }
  });

  const token = await gateway.approve(booking);
  time += 5000;

  const result = await gateway.dispatch(booking, token);

  assert.equal(result.reason, "APPROVAL_EXPIRED");
  assert.equal(calls.length, 0);
});

test("executes only once under concurrent replay", async () => {
  const { gateway, calls } = setup();
  const token = await gateway.approve(booking);

  await Promise.all([
    gateway.dispatch(booking, token),
    gateway.dispatch(booking, token)
  ]);

  assert.equal(calls.length, 1);
});

test("executes the original immutable request snapshot", async () => {
  const { gateway, calls } = setup();
  const mutable = { ...booking };
  const token = await gateway.approve(mutable);

  const pending = gateway.dispatch(mutable, token);
  mutable.payload = '{"nights":99}';

  assert.equal((await pending).status, "EXECUTED");
  assert.equal(calls[0].payload, booking.payload);
  assert.equal(Object.isFrozen(calls[0]), true);
});

test("does not restore approvals after execution failure", async () => {
  const { gateway } = setup({
    execute: async () => {
      throw new Error("Execution failed");
    }
  });

  const token = await gateway.approve(booking);

  assert.equal(
    (await gateway.dispatch(booking, token)).status,
    "FAILED"
  );

  assert.equal(
    (await gateway.dispatch(booking, token)).status,
    "DENY"
  );
});

test("rejects approval issuance for read actions", async () => {
  const { gateway } = setup();

  await assert.rejects(gateway.approve(search));
});

test("rejects malformed JSON payloads", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch({
    ...search,
    payload: "{"
  });

  assert.equal(result.status, "DENY");
  assert.equal(calls.length, 0);
});

test("uses trusted identity instead of caller claims", async () => {
  const { gateway, calls } = setup();

  await gateway.dispatch({
    ...search,
    callerId: "administrator",
    sessionId: "forged-session"
  });

  assert.equal(calls[0].callerId, "travel-assistant");
  assert.equal(calls[0].sessionId, "session-001");
});
