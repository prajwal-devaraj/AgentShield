import test from "node:test";
import assert from "node:assert/strict";

import {
  createPartnerSession
} from "../src/product/partner-session.mjs";

const production = Object.freeze({
  mode: "production",
  agentShieldOrigin: "https://agentshield.example.com",
  serviceDeskOrigin: "https://servicedesk.example.com"
});

function setup(options = {}) {
  const urls = [];

  let executions = 0;

  const session = createPartnerSession({
    callerOrigin: production.agentShieldOrigin,
    deployment: production,

    createClient(url) {
      urls.push(url);

      return {
        async connect() {},

        async request(type, payload) {
          if (type === "catalog") {
            return [{
              name: "get_service_status",
              effect: "read",
              availability: "bridge"
            }];
          }

          assert.equal(type, "execute");
          assert.equal(payload.name, "get_service_status");

          executions++;

          return {
            source: "ServiceDesk",
            fictional: true,
            service: {
              id: "payment",
              name: "Payment service",
              status: "degraded"
            }
          };
        },

        dispose() {}
      };
    },

    ...options
  });

  return {
    session,
    urls,
    executions: () => executions
  };
}

test("production session uses configured HTTPS bridge", async () => {
  const s = setup();

  const result =
    await s.session.getServiceStatus("payment");

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.auditRecorded, true);

  assert.deepEqual(s.urls, [
    "https://servicedesk.example.com/bridge/action-bridge.html"
  ]);

  assert.equal(s.executions(), 1);
});

test("production rejects an unconfigured caller origin", () => {
  assert.throws(() => setup({
    callerOrigin: "https://untrusted.example.com"
  }));
});

test("production rejects localhost callers", () => {
  assert.throws(() => setup({
    callerOrigin: "http://127.0.0.1:8093"
  }));
});

test("production rejects deceptive caller hostnames", () => {
  assert.throws(() => setup({
    callerOrigin:
      "https://agentshield.example.com.untrusted.example"
  }));
});

test("production rejects insecure partner configuration", () => {
  assert.throws(() => setup({
    deployment: {
      ...production,
      serviceDeskOrigin: "http://servicedesk.example.com"
    }
  }));
});

test("session captures deployment configuration", async () => {
  const config = { ...production };

  const s = setup({ deployment: config });

  config.serviceDeskOrigin =
    "https://untrusted.example.com";

  await s.session.getServiceStatus("payment");

  assert.deepEqual(s.urls, [
    "https://servicedesk.example.com/bridge/action-bridge.html"
  ]);
});

test("derived transport settings cannot override policy", async () => {
  const s = setup({
    deployment: {
      ...production,
      partnerBridgeUrl:
        "https://untrusted.example.com/bridge/action-bridge.html",
      allowLoopback: true
    }
  });

  const result =
    await s.session.getServiceStatus("payment");

  assert.equal(result.status, "EXECUTED");

  assert.deepEqual(s.urls, [
    "https://servicedesk.example.com/bridge/action-bridge.html"
  ]);
});

test("production retains privacy and authorization controls", async () => {
  const s = setup();

  const privacy = await s.session.testPrivacy();
  const unauthorized =
    await s.session.testUnauthorizedAction();

  assert.equal(privacy.status, "DENY");
  assert.equal(privacy.reason, "SENSITIVE_DATA_BLOCKED");

  assert.equal(unauthorized.status, "DENY");
  assert.equal(unauthorized.reason, "ACTION_NOT_ALLOWED");

  assert.equal(s.urls.length, 0);
  assert.equal(s.executions(), 0);

  const evidence = await s.session.verifyEvidence();

  assert.equal(evidence.report.valid, true);
  assert.equal(evidence.clientCreations, 0);
  assert.equal(evidence.inFlight, false);
});

test("rejects invalid client factory during session creation", () => {
  assert.throws(() => setup({
    createClient: null
  }));
});
