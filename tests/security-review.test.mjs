import test from "node:test";
import assert from "node:assert/strict";
import { createAuditedGateway } from "../src/security/audited-gateway.mjs";

const destination = "https://agents.example/actions";

function setup() {
  const calls = [];

  const gateway = createAuditedGateway({
    sessionId: "review-session",
    callerId: "travel-assistant",
    rules: [
      { destination, action: "search_rooms", effect: "read" },
      { destination, action: "place_booking", effect: "write" }
    ],
    execute: async scope => {
      calls.push(scope);
      return { completed: true };
    }
  });

  return { ...gateway, calls };
}

test("captures requests before asynchronous audit writes", async () => {
  const { agent, calls } = setup();

  const request = {
    destination,
    action: "search_rooms",
    payload: '{"nights":2}'
  };

  const pending = agent.dispatch(request);

  request.payload = '{"nights":99}';

  const result = await pending;

  assert.equal(result.status, "EXECUTED");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].payload, '{"nights":2}');
});

test("binds approval to the original request snapshot", async () => {
  const { agent, control, calls } = setup();

  const request = {
    destination,
    action: "place_booking",
    payload: '{"nights":2}'
  };

  const pending = control.approve(request);

  request.payload = '{"nights":99}';

  const token = await pending;

  const modified = await agent.dispatch(request, token);

  assert.equal(modified.status, "DENY");
  assert.equal(modified.reason, "SCOPE_MISMATCH");
  assert.equal(calls.length, 0);

  const original = await agent.dispatch({
    ...request,
    payload: '{"nights":2}'
  }, token);

  assert.equal(original.status, "EXECUTED");
  assert.equal(calls.length, 1);
});

test("rejects invalid request objects safely", async () => {
  const { agent, calls } = setup();

  const result = await agent.dispatch(null);

  assert.equal(result.status, "DENY");
  assert.equal(calls.length, 0);
});
