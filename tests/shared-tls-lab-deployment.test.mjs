import test from "node:test";
import assert from "node:assert/strict";

import {
  createDeploymentConfig,
  sharedTlsLabConfig,
  tlsLabConfig,
  developmentConfig
} from "../src/product/deployment-config.mjs";

test("creates the shared HTTPS deployment configuration", () => {
  assert.deepEqual(sharedTlsLabConfig, {
    mode: "shared-tls-lab",
    agentShieldOrigin: "https://agentshield.test:8445",
    serviceDeskOrigin: "https://servicedesk.test:8445",
    partnerBridgeUrl:
      "https://servicedesk.test:8445/bridge/action-bridge.html",
    allowLoopback: false
  });
});

test("shared deployment uses separate origins on one port", () => {
  const agent = new URL(sharedTlsLabConfig.agentShieldOrigin);
  const partner = new URL(sharedTlsLabConfig.serviceDeskOrigin);

  assert.equal(agent.port, partner.port);
  assert.equal(agent.port, "8445");
  assert.notEqual(agent.origin, partner.origin);
});

test("shared deployment configuration is immutable", () => {
  assert.equal(Object.isFrozen(sharedTlsLabConfig), true);
});

test("accepts exact explicit shared laboratory origins", () => {
  assert.deepEqual(createDeploymentConfig({
    mode: "shared-tls-lab",
    agentShieldOrigin: "https://agentshield.test:8445",
    serviceDeskOrigin: "https://servicedesk.test:8445"
  }), sharedTlsLabConfig);
});

test("rejects unauthorized shared laboratory origins", () => {
  const invalid = [
    {
      agentShieldOrigin: "https://agentshield.test:8443"
    },
    {
      serviceDeskOrigin: "https://servicedesk.test:8444"
    },
    {
      agentShieldOrigin: "https://servicedesk.test:8445"
    },
    {
      agentShieldOrigin: "http://agentshield.test:8445"
    },
    {
      serviceDeskOrigin: "https://untrusted.test:8445"
    }
  ];

  for (const origins of invalid) {
    assert.throws(() => createDeploymentConfig({
      mode: "shared-tls-lab",
      ...origins
    }), /Invalid shared TLS laboratory origins/);
  }
});

test("preserves existing development and TLS laboratory modes", () => {
  assert.equal(
    developmentConfig.agentShieldOrigin,
    "http://127.0.0.1:8093"
  );

  assert.equal(
    developmentConfig.serviceDeskOrigin,
    "http://127.0.0.1:8098"
  );

  assert.equal(
    tlsLabConfig.agentShieldOrigin,
    "https://agentshield.test:8443"
  );

  assert.equal(
    tlsLabConfig.serviceDeskOrigin,
    "https://servicedesk.test:8444"
  );
});

test("production cannot use shared laboratory origins", () => {
  assert.throws(() => createDeploymentConfig({
    mode: "production",
    agentShieldOrigin: sharedTlsLabConfig.agentShieldOrigin,
    serviceDeskOrigin: sharedTlsLabConfig.serviceDeskOrigin
  }), /Unsafe public deployment origin/);
});
