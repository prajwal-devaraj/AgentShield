import test from "node:test";
import assert from "node:assert/strict";
import { inspectManifest } from "../src/protocol/manifest-inspector.mjs";

const base = "https://agents.example/agent-manifest.json";

const manifest = {
  networks: [{
    name: "security_network",
    front_man: "assistant",
    hocon: "./network.json"
  }],
  peer_policy: { mode: "closed" }
};

test("enforces size limits on multibyte input", () => {
  const raw = JSON.stringify({
    ...manifest,
    description: "\u20AC".repeat(100000)
  });

  const report = inspectManifest(raw, base);
  assert.equal(report.valid, false);
  assert.ok(report.findings.some(
    item => item.code === "MANIFEST_TOO_LARGE"
  ));
});

test("accepts the exact byte limit", () => {
  const raw = JSON.stringify(manifest);
  const padded = raw.padEnd(262144, " ");

  assert.equal(inspectManifest(padded, base).valid, true);
});

test("validation errors invalidate the manifest", () => {
  const report = inspectManifest("{}", base);
  assert.equal(report.valid, false);
  assert.ok(report.findings.some(
    item => item.severity === "error"
  ));
});

test("warnings do not invalidate manifest structure", () => {
  const raw = JSON.stringify({
    ...manifest,
    allowed_peers: ["http://localhost:8081"]
  });

  const report = inspectManifest(raw, base);
  assert.equal(report.valid, true);
  assert.ok(report.findings.some(
    item => item.code === "INSECURE_PEER"
  ));
});
