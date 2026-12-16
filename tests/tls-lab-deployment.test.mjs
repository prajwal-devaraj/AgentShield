import test from "node:test";
import assert from "node:assert/strict";

import {
  createDeploymentConfig,
  developmentConfig,
  tlsLabConfig
} from "../src/product/deployment-config.mjs";

const agent = "https://agentshield.test:8443";
const partner = "https://servicedesk.test:8444";

test("creates isolated TLS laboratory configuration", () => {
  assert.deepEqual(tlsLabConfig, {
    mode: "tls-lab",
    agentShieldOrigin: agent,
    serviceDeskOrigin: partner,
    partnerBridgeUrl: partner + "/bridge/action-bridge.html",
    allowLoopback: false
  });
});

test("accepts exact configured TLS laboratory origins", () => {
  assert.deepEqual(
    createDeploymentConfig({
      mode: "tls-lab",
      agentShieldOrigin: agent,
      serviceDeskOrigin: partner
    }),
    tlsLabConfig
  );
});

test("protects TLS laboratory configuration from mutation", () => {
  assert.ok(Object.isFrozen(tlsLabConfig));

  assert.throws(() => {
    tlsLabConfig.agentShieldOrigin = partner;
  }, TypeError);
});

test("rejects unauthorized TLS laboratory origins", () => {
  for (const origin of [
    "https://untrusted.test:8443",
    "https://agentshield.test:8445",
    "https://agentshield.test:8443/path",
    "https://agentshield.test:8443?query=1",
    "https://user:pass@agentshield.test:8443"
  ]) {
    assert.throws(
      () => createDeploymentConfig({
        mode: "tls-lab",
        agentShieldOrigin: origin
      }),
      /Invalid TLS laboratory origins/
    );
  }
});

test("rejects swapped service identities", () => {
  assert.throws(
    () => createDeploymentConfig({
      mode: "tls-lab",
      agentShieldOrigin: partner,
      serviceDeskOrigin: agent
    }),
    /Invalid TLS laboratory origins/
  );
});

test("rejects unencrypted partner configuration", () => {
  assert.throws(
    () => createDeploymentConfig({
      mode: "tls-lab",
      serviceDeskOrigin: "http://servicedesk.test:8444"
    }),
    /Invalid TLS laboratory origins/
  );
});

test("preserves existing HTTP development configuration", () => {
  assert.equal(
    developmentConfig.agentShieldOrigin,
    "http://127.0.0.1:8093"
  );

  assert.equal(
    developmentConfig.serviceDeskOrigin,
    "http://127.0.0.1:8098"
  );

  assert.equal(developmentConfig.allowLoopback, true);
});

test("production rejects TLS laboratory origins with ports", () => {
  assert.throws(
    () => createDeploymentConfig({
      mode: "production",
      agentShieldOrigin: agent,
      serviceDeskOrigin: partner
    }),
    /Unsafe public deployment origin/
  );
});
