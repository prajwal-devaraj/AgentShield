import {
  createHostingServer,
  HOSTING_VERSION
} from "../src/hosting/http-server.mjs";

import {
  sharedTlsLabConfig
} from "../src/product/deployment-config.mjs";

import {
  readFileSync,
  existsSync
} from "node:fs";

import { join } from "node:path";

const host = "127.0.0.1";

const [
  agentShieldDirectory,
  serviceDeskDirectory,
  ...extra
] = process.argv.slice(2);

if (
  !agentShieldDirectory ||
  !serviceDeskDirectory ||
  extra.length !== 0
) {
  throw new Error(
    "AgentShield and ServiceDesk build directories required"
  );
}

const deployment = sharedTlsLabConfig;

const agentOrigin = new URL(deployment.agentShieldOrigin);
const partnerOrigin = new URL(deployment.serviceDeskOrigin);

if (
  agentOrigin.port !== partnerOrigin.port ||
  agentOrigin.port !== "8445"
) {
  throw new Error("Invalid shared laboratory port");
}

const port = Number(agentOrigin.port);

const expectedSettings =
  "export const deployment = Object.freeze(" +
  JSON.stringify(deployment, null, 2) +
  ");\n";

function verifyBuild(directory, brand) {
  const manifest = JSON.parse(
    readFileSync(
      join(directory, "agent-manifest.json"),
      "utf8"
    )
  );

  if (manifest.brand !== brand) {
    throw new Error("Build identity mismatch: " + brand);
  }

  const actualSettings = readFileSync(
    join(directory, "deployment-settings.mjs"),
    "utf8"
  );

  if (actualSettings !== expectedSettings) {
    throw new Error(
      "Build deployment configuration mismatch: " + brand
    );
  }

  if (!existsSync(join(directory, "index.html"))) {
    throw new Error("Missing website entry point: " + brand);
  }
}

verifyBuild(agentShieldDirectory, "AgentShield");
verifyBuild(serviceDeskDirectory, "ServiceDesk");

if (existsSync(join(
  agentShieldDirectory,
  "bridge",
  "bridge-actions.js"
))) {
  throw new Error("Unsafe inbound AgentShield bridge artifact");
}

for (const file of [
  "action-bridge.html",
  "bridge-actions.js"
]) {
  if (!existsSync(join(serviceDeskDirectory, "bridge", file))) {
    throw new Error("Missing ServiceDesk bridge resource");
  }
}

const tlsRoot = process.env.AGENTSHIELD_MULTI_TLS_LAB;

if (!tlsRoot) {
  throw new Error("TLS laboratory directory required");
}

function credentials(target) {
  return {
    key: readFileSync(
      join(tlsRoot, target, "server-key.pem")
    ),
    cert: readFileSync(
      join(tlsRoot, target, "server-cert.pem")
    )
  };
}

const server = createHostingServer({
  sharedTlsLab: {
    agentShieldDirectory,
    serviceDeskDirectory,
    agentShieldCredentials: credentials("agentshield"),
    serviceDeskCredentials: credentials("servicedesk")
  }
});

server.on("error", error => {
  console.error("Hosting engine failed:", error.code);
  process.exitCode = 1;
});

server.listen(port, host, () => {
  console.log("AGENTSHIELD NATIVE HOSTING ENGINE");
  console.log("Version:", HOSTING_VERSION);
  console.log("Mode:", deployment.mode);
  console.log("Transport: HTTPS");
  console.log("Bind address:", host);
  console.log("Shared port:", port);
  console.log("AgentShield:", deployment.agentShieldOrigin);
  console.log("ServiceDesk:", deployment.serviceDeskOrigin);
  console.log("Website identity validation: PASSED");
});

process.once("SIGINT", () => {
  server.close(() => {
    console.log("Shared hosting engine stopped.");
  });

  server.closeAllConnections();
});
