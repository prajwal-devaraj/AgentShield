import test from "node:test";
import assert from "node:assert/strict";
import { createActionGateway } from "../src/security/action-gateway.mjs";

const destination = "https://agents.example/actions";

function setup() {
  const calls = [];

  const gateway = createActionGateway({
    sessionId: "privacy-session",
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

  return { gateway, calls };
}

function request(action, data) {
  return {
    destination,
    action,
    payload: JSON.stringify(data)
  };
}

test("executes ordinary read requests", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("search_rooms", { nights: 2 })
  );

  assert.equal(result.status, "EXECUTED");
  assert.equal(calls.length, 1);
});

test("executes approved non-sensitive writes", async () => {
  const { gateway, calls } = setup();

  const action = request("place_booking", {
    room: "garden",
    nights: 2
  });

  const token = await gateway.approve(action);

  assert.equal(
    (await gateway.dispatch(action, token)).status,
    "EXECUTED"
  );

  assert.equal(calls.length, 1);
});

test("blocks credentials in read actions", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("search_rooms", {
      api_key: "fictional-key"
    })
  );

  assert.equal(result.reason, "SENSITIVE_DATA_BLOCKED");
  assert.equal(calls.length, 0);
});

test("blocks sensitive writes before approval", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("place_booking", {
      password: "fictional-secret"
    })
  );

  assert.equal(result.status, "DENY");
  assert.equal(result.reason, "SENSITIVE_DATA_BLOCKED");
  assert.equal(calls.length, 0);
});

test("prevents approval issuance for sensitive requests", async () => {
  const { gateway } = setup();

  await assert.rejects(
    gateway.approve(
      request("place_booking", {
        accessToken: "fictional-token"
      })
    )
  );
});

test("blocks nested personal information", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("search_rooms", {
      users: [{
        profile: {
          email: "demo@example.com"
        }
      }]
    })
  );

  assert.equal(result.reason, "SENSITIVE_DATA_BLOCKED");
  assert.equal(calls.length, 0);
});

test("blocks sensitive property names", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("search_rooms", {
      "demo@example.com": "private"
    })
  );

  assert.equal(result.reason, "SENSITIVE_DATA_BLOCKED");
  assert.equal(calls.length, 0);
});

test("fails closed when privacy inspection exceeds limits", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch({
    destination,
    action: "search_rooms",
    payload: "[".repeat(40) + "0" + "]".repeat(40)
  });

  assert.equal(result.reason, "PRIVACY_INSPECTION_FAILED");
  assert.equal(calls.length, 0);
});

test("preserves original approval after blocked modification", async () => {
  const { gateway, calls } = setup();

  const original = request("place_booking", {
    nights: 2
  });

  const token = await gateway.approve(original);

  const blocked = await gateway.dispatch(
    request("place_booking", {
      nights: 2,
      password: "fictional-secret"
    }),
    token
  );

  assert.equal(blocked.reason, "SENSITIVE_DATA_BLOCKED");
  assert.equal(calls.length, 0);

  const result = await gateway.dispatch(original, token);

  assert.equal(result.status, "EXECUTED");
  assert.equal(calls.length, 1);
});

test("does not expose blocked secrets in gateway decisions", async () => {
  const { gateway, calls } = setup();

  const result = await gateway.dispatch(
    request("search_rooms", {
      secret: "fictional-confidential-value"
    })
  );

  assert.equal(result.allowed, false);
  assert.equal(calls.length, 0);

  assert.equal(
    JSON.stringify(result).includes(
      "fictional-confidential-value"
    ),
    false
  );
});
