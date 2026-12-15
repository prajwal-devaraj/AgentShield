import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

const host = "127.0.0.1";
const port = 8100;

const server = createHostingServer();

server.on("error", error => {
  console.error("Hosting engine failed:", error.code);
  process.exitCode = 1;
});

server.listen(port, host, () => {
  console.log("AGENTSHIELD NATIVE HOSTING ENGINE");
  console.log("Version: 0.1.0");
  console.log("Transport: HTTP loopback");
  console.log(`Server: http://${host}:${port}/`);
  console.log(`Health: http://${host}:${port}/healthz`);
});

process.once("SIGINT", () => {
  server.close(() => {
    console.log("Hosting engine stopped.");
  });
});
