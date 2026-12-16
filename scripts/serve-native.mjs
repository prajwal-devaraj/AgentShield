import {
  createHostingServer,
  HOSTING_VERSION
} from "../src/hosting/http-server.mjs";

import {
  createDeploymentConfig
} from "../src/product/deployment-config.mjs";

import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const host = "127.0.0.1";

const targets = Object.freeze({
  agentshield: {
    brand: "AgentShield"
  },
  servicedesk: {
    brand: "ServiceDesk"
  }
});

const [target, directory, flag, ...extra] =
  process.argv.slice(2);

if (
  extra.length !== 0 ||
  (flag !== undefined && flag !== "--tls-lab")
) {
  throw new Error("Invalid hosting arguments");
}

const encrypted = flag === "--tls-lab";

let port = 8100;
let options = {};
let brand = "Hosting Engine";
let origin = `http://${host}:${port}`;

if (target !== undefined) {
  if (!Object.hasOwn(targets, target) || !directory) {
    throw new Error("Valid target and build directory required");
  }

  const config = targets[target];

  const deployment = createDeploymentConfig({
    mode: encrypted ? "tls-lab" : "development"
  });

  const manifest = JSON.parse(
    readFileSync(
      join(directory, "agent-manifest.json"),
      "utf8"
    )
  );

  if (manifest.brand !== config.brand) {
    throw new Error("Build identity mismatch");
  }

  const expectedSettings =
    "export const deployment = Object.freeze(" +
    JSON.stringify(deployment, null, 2) +
    ");\n";

  const actualSettings = readFileSync(
    join(directory, "deployment-settings.mjs"),
    "utf8"
  );

  if (actualSettings !== expectedSettings) {
    throw new Error("Build deployment configuration mismatch");
  }

  origin = target === "agentshield"
    ? deployment.agentShieldOrigin
    : deployment.serviceDeskOrigin;

  port = Number(new URL(origin).port);
  brand = config.brand;

  options = {
    staticDirectory: directory
  };

  if (encrypted) {
    const root = process.env.AGENTSHIELD_MULTI_TLS_LAB;

    if (!root) {
      throw new Error("TLS laboratory directory required");
    }

    if (
      target === "agentshield" &&
      existsSync(join(directory, "bridge", "bridge-actions.js"))
    ) {
      throw new Error("Unsafe inbound bridge artifact");
    }

    options.tlsLabService = target;

    options.tlsCredentials = {
      key: readFileSync(join(root, target, "server-key.pem")),
      cert: readFileSync(join(root, target, "server-cert.pem"))
    };
  } else {
    options.bridgeCallerOrigin = target === "servicedesk"
      ? deployment.agentShieldOrigin
      : null;
  }
}

const server = createHostingServer(options);

server.on("error", error => {
  console.error("Hosting engine failed:", error.code);
  process.exitCode = 1;
});

server.listen(port, host, () => {
  console.log("AGENTSHIELD NATIVE HOSTING ENGINE");
  console.log("Version:", HOSTING_VERSION);
  console.log("Application:", brand);
  console.log("Transport:", encrypted ? "HTTPS" : "HTTP");
  console.log("Bind address:", host);
  console.log(`Server: ${origin}/`);
  console.log(`Health: ${origin}/healthz`);
});

process.once("SIGINT", () => {
  server.close(() => {
    console.log("Hosting engine stopped.");
  });
});
