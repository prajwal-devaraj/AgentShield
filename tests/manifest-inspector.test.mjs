import test from "node:test";
import assert from "node:assert/strict";
import { inspectManifest } from "../src/protocol/manifest-inspector.mjs";

const base = "https://agents.example/agent-manifest.json";

function fixture() {
  return {
    brand: "Example Agent",
    networks: [{
      name: "example_network",
      front_man: "assistant",
      hocon: "./network.json"
    }],
    allowed_peers: ["https://partner.example"],
    peer_policy: { mode: "closed" }
  };
}

function inspect(manifest) {
  return inspectManifest(JSON.stringify(manifest), base);
}

function expectFinding(report, code) {
  assert.ok(
    report.findings.some(item => item.code === code),
    `Expected finding: ${code}`
  );
}

test("accepts a well-formed manifest", () => {
  const report = inspect(fixture());
  assert.equal(report.valid, true);
  assert.equal(report.networkCount, 1);
  assert.deepEqual(report.findings, []);
});

test("rejects malformed JSON", () => {
  expectFinding(inspectManifest("{", base), "INVALID_JSON");
});

test("rejects non-string input", () => {
  expectFinding(inspectManifest(null, base), "INVALID_INPUT");
});

test("rejects oversized input", () => {
  expectFinding(
    inspectManifest("x".repeat(262145), base),
    "MANIFEST_TOO_LARGE"
  );
});

test("rejects non-object manifests", () => {
  expectFinding(inspect([]), "INVALID_MANIFEST");
});

test("rejects missing networks", () => {
  expectFinding(inspect({}), "MISSING_NETWORKS");
});

test("rejects invalid network entries", () => {
  const manifest = fixture();
  manifest.networks = [null];
  expectFinding(inspect(manifest), "INVALID_NETWORK");
});

test("detects missing network names", () => {
  const manifest = fixture();
  delete manifest.networks[0].name;
  expectFinding(inspect(manifest), "MISSING_NETWORK_NAME");
});

test("detects missing front man", () => {
  const manifest = fixture();
  delete manifest.networks[0].front_man;
  expectFinding(inspect(manifest), "MISSING_FRONT_MAN");
});

test("detects duplicate network identities", () => {
  const manifest = fixture();
  manifest.networks.push({ ...manifest.networks[0] });
  expectFinding(inspect(manifest), "DUPLICATE_NETWORK");
});

test("detects missing network references", () => {
  const manifest = fixture();
  delete manifest.networks[0].hocon;
  expectFinding(inspect(manifest), "MISSING_REFERENCE");
});

test("rejects executable URL schemes", () => {
  const manifest = fixture();
  manifest.networks[0].hocon = "javascript:void(0)";
  expectFinding(inspect(manifest), "UNSAFE_REFERENCE");
});

test("flags cross-origin references", () => {
  const manifest = fixture();
  manifest.networks[0].hocon = "https://external.example/network.json";
  expectFinding(inspect(manifest), "CROSS_ORIGIN_REFERENCE");
});

test("rejects invalid peer lists", () => {
  const manifest = fixture();
  manifest.allowed_peers = "https://partner.example";
  expectFinding(inspect(manifest), "INVALID_PEER_LIST");
});

test("rejects peer URLs containing paths", () => {
  const manifest = fixture();
  manifest.allowed_peers = ["https://partner.example/path"];
  expectFinding(inspect(manifest), "INVALID_PEER_ORIGIN");
});

test("flags unencrypted peers", () => {
  const manifest = fixture();
  manifest.allowed_peers = ["http://partner.example"];
  expectFinding(inspect(manifest), "INSECURE_PEER");
});

test("flags policies requiring review", () => {
  const manifest = fixture();
  delete manifest.peer_policy;
  expectFinding(inspect(manifest), "PEER_POLICY_REVIEW");
});

test("rejects invalid manifest base URLs", () => {
  expectFinding(
    inspectManifest(JSON.stringify(fixture()), "invalid"),
    "INVALID_MANIFEST_URL"
  );
});
