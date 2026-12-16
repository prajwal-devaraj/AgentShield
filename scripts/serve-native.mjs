import {
  createHostingServer,
  HOSTING_VERSION
} from "../src/hosting/http-server.mjs";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const host = "127.0.0.1";

const targets = Object.freeze({
  agentshield: {
    port: 8093,
    brand: "AgentShield",
    bridgeCallerOrigin: null
  },
  servicedesk: {
    port: 8098,
    brand: "ServiceDesk",
    bridgeCallerOrigin: "http://127.0.0.1:8093"
  }
});

const [target, directory] = process.argv.slice(2);

let port = 8100;
let options = {};
let brand = "Hosting Engine";

if (target !== undefined) {
  if (!Object.hasOwn(targets, target) || !directory) {
    throw new Error("Valid target and build directory required");
  }

  const config = targets[target];

  const manifest = JSON.parse(
    readFileSync(
      join(directory, "agent-manifest.json"),
      "utf8"
    )
  );

  if (manifest.brand !== config.brand) {
    throw new Error("Build identity mismatch");
  }

  port = config.port;
  brand = config.brand;

  options = {
    staticDirectory: directory,
    bridgeCallerOrigin: config.bridgeCallerOrigin
  };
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
  console.log("Transport: HTTP loopback");
  console.log(`Server: http://${host}:${port}/`);
  console.log(`Health: http://${host}:${port}/healthz`);
});

process.once("SIGINT", () => {
  server.close(() => {
    console.log("Hosting engine stopped.");
  });
});
