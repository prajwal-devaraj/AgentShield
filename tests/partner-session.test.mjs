import test from "node:test";
import assert from "node:assert/strict";

import {
  listServices,
  getServiceStatus
} from "../partner-source/service-engine.mjs";

import {
  registerActions
} from "../partner-source/bridge/bridge-actions.js";

import {
  createPartnerSession
} from "../src/product/partner-session.mjs";

function setup() {
  const actions = new Map();

  registerActions({
    register(action) {
      actions.set(action.name, action);
    }
  });

  let executions = 0;

  const session = createPartnerSession({
    callerOrigin: "http://127.0.0.1:8093",

    createClient(url) {
      assert.equal(
        url,
        "http://127.0.0.1:8098/bridge/action-bridge.html"
      );

      return {
        async connect() {},

        async request(type, data) {
          if (type === "catalog") {
            return [...actions.values()].map(action => ({
              name: action.name,
              effect: action.effect,
              availability: action.availability
            }));
          }

          assert.equal(type, "execute");
          executions++;

          return actions.get(data.name).execute(data.args);
        },

        dispose() {}
      };
    }
  });

  return {
    session,
    actions,
    executions: () => executions
  };
}

test("partner lists three fictional services", () => {
  const result = listServices();

  assert.equal(result.source, "ServiceDesk");
  assert.equal(result.fictional, true);
  assert.equal(result.services.length, 3);
});

test("partner returns correct service status", () => {
  assert.equal(
    getServiceStatus("payment").service.status,
    "degraded"
  );

  assert.equal(
    getServiceStatus("identity").service.status,
    "operational"
  );
});

test("partner rejects unknown service identifiers", () => {
  for (const value of [null, 123, "unknown", "__proto__"]) {
    assert.throws(
      () => getServiceStatus(value),
      /Unknown service/
    );
  }
});

test("partner exposes exactly two restricted read actions", () => {
  const { actions } = setup();

  assert.equal(actions.size, 2);

  for (const action of actions.values()) {
    assert.equal(action.effect, "read");
    assert.equal(action.availability, "bridge");

    assert.deepEqual(action.callerOrigins, [
      "http://127.0.0.1:8093"
    ]);
  }
});

test("partner rejects unexpected arguments", () => {
  const { actions } = setup();

  assert.throws(() =>
    actions.get("list_services").execute({ extra: true })
  );

  assert.throws(() =>
    actions.get("get_service_status").execute({})
  );
});

test("guarded session retrieves service directory", async () => {
  const { session, executions } = setup();
  const result = await session.listServices();

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.result.services.length, 3);
  assert.equal(result.auditRecorded, true);
  assert.equal(executions(), 1);
});

test("guarded session retrieves individual status", async () => {
  const { session, executions } = setup();
  const result = await session.getServiceStatus("payment");

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.result.service.status, "degraded");
  assert.equal(executions(), 1);
});

test("privacy and unauthorized actions never reach partner", async () => {
  const { session, executions } = setup();

  const privacy = await session.testPrivacy();
  const denied = await session.testUnauthorizedAction();

  assert.equal(privacy.status, "DENY");
  assert.equal(privacy.reason, "SENSITIVE_DATA_BLOCKED");

  assert.equal(denied.status, "DENY");
  assert.equal(denied.reason, "ACTION_NOT_ALLOWED");

  assert.equal(privacy.clientCreations, 0);
  assert.equal(denied.clientCreations, 0);
  assert.equal(executions(), 0);
});

test("unconfigured caller origin is rejected", () => {
  assert.throws(() =>
    createPartnerSession({
      callerOrigin: "https://unknown.example",
      createClient() {}
    }),
    /Partner origin not configured/
  );
});

test("partner communication produces valid audit evidence", async () => {
  const { session, executions } = setup();

  await session.listServices();
  await session.getServiceStatus("payment");
  await session.testPrivacy();
  await session.testUnauthorizedAction();

  const evidence = await session.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(evidence.checkpoint.count, 8);
  assert.equal(evidence.clientCreations, 2);
  assert.equal(executions(), 2);

  assert.equal(
    JSON.stringify(evidence).includes("demo@example.com"),
    false
  );
});
