import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  writeFileSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createDeploymentConfig
} from "../src/product/deployment-config.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));

const revision =
  "7d99d6361743812963d071c65705a151e1e09293";

const reference = process.env.AGENTIC_REFERENCE;

if (!reference) {
  throw new Error("Set AGENTIC_REFERENCE first.");
}

const referencePath = resolve(reference);

function git(...args) {
  return execFileSync(
    "git",
    ["-C", referencePath, ...args],
    { encoding: "utf8" }
  ).trim();
}

if (git("rev-parse", "HEAD") !== revision) {
  throw new Error("Official runtime revision mismatch.");
}

if (git("status", "--porcelain", "--untracked-files=all")) {
  throw new Error("Official reference repository is not clean.");
}

const skill = join(
  referencePath,
  "skills",
  "agentify-website"
);

const target = process.argv[2] ?? "agentshield";

const targets = Object.freeze({
  agentshield: {
    brand: "AgentShield",
    source: "site-source",
    network: "agentshield"
  },
  servicedesk: {
    brand: "ServiceDesk",
    source: "partner-source",
    network: "servicedesk"
  }
});

if (!Object.hasOwn(targets, target)) {
  throw new Error("Unknown build target");
}

const config = targets[target];

const deployment = createDeploymentConfig({
  mode: process.env.AGENTSHIELD_DEPLOYMENT_MODE ?? "development",
  agentShieldOrigin: process.env.AGENTSHIELD_ORIGIN,
  serviceDeskOrigin: process.env.SERVICEDESK_ORIGIN
});

const output = mkdtempSync(
  join(tmpdir(), `${config.brand}-build-`)
);

console.log("Building", config.brand);
console.log("Deployment mode:", deployment.mode);
console.log("AgentShield origin:", deployment.agentShieldOrigin);
console.log("ServiceDesk origin:", deployment.serviceDeskOrigin);
console.log("Runtime revision:", revision);
console.log("Output:", output);

cpSync(join(root, config.source), output, {
  recursive: true
});

if (target === "agentshield") {
  cpSync(join(root, "src"), join(output, "src"), {
    recursive: true
  });

  rmSync(join(output, "src", "hosting"), {
    recursive: true,
    force: true
  });
}

cpSync(join(skill, "runtime"), join(output, "runtime"), {
  recursive: true
});

writeFileSync(
  join(output, "deployment-settings.mjs"),
  "export const deployment = Object.freeze(" +
    JSON.stringify(deployment, null, 2) +
    ");\n",
  "utf8"
);

if (
  target === "agentshield" &&
  deployment.mode !== "development"
) {
  rmSync(join(output, "bridge", "bridge-actions.js"));
}

const compiler = join(
  skill,
  "scripts",
  "build_network.mjs"
);

const args = [
  compiler,
  join(output, `${config.network}.hocon`),
  "--manifest",
  join(output, "agent-manifest.json")
];

execFileSync(process.execPath, args, {
  stdio: "inherit"
});

execFileSync(process.execPath, [...args, "--check"], {
  stdio: "inherit"
});

const required = target === "servicedesk" ? [
  "deployment-settings.mjs",
  "index.html",
  "styles.css",
  "app.js",
  "site.js",
  "assistant.css",
  "service-engine.mjs",
  "site-actions.js",
  "agent-manifest.json",
  "servicedesk.network.json",
  "agent-mcp.json",
  "links.json",
  ".well-known/nsdeploy.json",
  ".well-known/nsdeploy-agent.json",
  "bridge/action-bridge.html",
  "bridge/agent-manifest.json",
  "bridge/bridge-actions.js",
  "runtime/index.js"
] : [
  "deployment-settings.mjs",
  "src/product/deployment-config.mjs",
  "index.html",
  "styles.css",
  "app.js",
  "site.js",
  "assistant.css",
  "execution-graph.js",
  "threat-lab-ui.js",
  "src/product/threat-lab.mjs",
  "site-actions.js",
  "agent-manifest.json",
  "agentshield.network.json",
  "agent-mcp.json",
  "links.json",
  ".well-known/nsdeploy.json",
  ".well-known/nsdeploy-agent.json",
  "bridge/action-bridge.html",
  "bridge/agent-manifest.json",
  ...(deployment.mode === "development"
    ? ["bridge/bridge-actions.js"]
    : []),
  "runtime/index.js",
  "partner-client.js",
  "src/product/partner-agent-actions.mjs",
  "partner-ui.js",
  "src/product/partner-session.mjs",
  "src/product/partner-contract.mjs",
  "src/runtime/guarded-bridge.mjs",
  "src/product/security-console.mjs",
  "local-intelligence-ui.js",
  "src/intelligence/model.json",
  "src/intelligence/classifier.mjs",
  "src/intelligence/orchestrator.mjs",
  "src/intelligence/response-formatter.mjs"
];

for (const file of required) {
  if (!existsSync(join(output, file))) {
    throw new Error(`Missing build artifact: ${file}`);
  }
}

console.log("");
console.log("BUILD SUCCESSFUL");
console.log(`Required artifacts: ${required.length}/${required.length}`);
console.log("Build directory:", output);
