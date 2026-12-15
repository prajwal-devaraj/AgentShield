import test from "node:test";
import assert from "node:assert/strict";

import {
  createDeploymentConfig,
  developmentConfig
} from "../src/product/deployment-config.mjs";

const production = {
  mode: "production",
  agentShieldOrigin: "https://agentshield.example.com",
  serviceDeskOrigin: "https://servicedesk.example.com"
};

test("preserves existing local development configuration", () => {
  assert.equal(developmentConfig.mode, "development");

  assert.equal(
    developmentConfig.agentShieldOrigin,
    "http://127.0.0.1:8093"
  );

  assert.equal(
    developmentConfig.partnerBridgeUrl,
    "http://127.0.0.1:8098/bridge/action-bridge.html"
  );

  assert.equal(developmentConfig.allowLoopback, true);
  assert.equal(Object.isFrozen(developmentConfig), true);
});

test("creates immutable HTTPS deployment configuration", () => {
  const config = createDeploymentConfig(production);

  assert.equal(config.mode, "production");
  assert.equal(config.allowLoopback, false);

  assert.equal(
    config.partnerBridgeUrl,
    "https://servicedesk.example.com/bridge/action-bridge.html"
  );

  assert.equal(Object.isFrozen(config), true);

  assert.throws(() => {
    config.serviceDeskOrigin = "https://untrusted.example.com";
  });
});

const unsafeOrigins = [
  "http://agentshield.example.com",
  "https://user:pass@agentshield.example.com",
  "https://agentshield.example.com/path",
  "https://agentshield.example.com?query=1",
  "https://agentshield.example.com#fragment",
  "https://*.example.com",
  "https://agentshield.example.com/",
  "https://agentshield.example.com:8443",
  "https://127.0.0.1",
  "https://demo.localhost",
  "https://localhost",
  "not-a-url"
];

for (const origin of unsafeOrigins) {
  test(`rejects unsafe deployment origin: ${origin}`, () => {
    assert.throws(() => createDeploymentConfig({
      ...production,
      agentShieldOrigin: origin
    }));

    assert.throws(() => createDeploymentConfig({
      ...production,
      serviceDeskOrigin: origin
    }));
  });
}

test("requires distinct public origins", () => {
  assert.throws(() => createDeploymentConfig({
    ...production,
    serviceDeskOrigin: production.agentShieldOrigin
  }));
});

test("requires explicit production origins", () => {
  assert.throws(() => createDeploymentConfig({
    mode: "production"
  }));
});

test("rejects unauthorized development origin overrides", () => {
  assert.throws(() => createDeploymentConfig({
    mode: "development",
    agentShieldOrigin: "http://127.0.0.1:9000"
  }));
});

test("rejects unknown deployment modes", () => {
  assert.throws(() => createDeploymentConfig({
    mode: "unrestricted"
  }));
});
