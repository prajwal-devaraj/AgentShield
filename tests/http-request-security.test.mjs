import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createConnection } from "node:net";

import {
  createHostingServer,
  HOSTING_VERSION
} from "../src/hosting/http-server.mjs";

async function withServer(operation) {
  const server = createHostingServer();

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  try {
    await operation(server.address().port);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

function rawRequest(port, message) {
  return new Promise((resolve, reject) => {
    let output = "";

    const socket = createConnection({
      host: "127.0.0.1",
      port
    });

    socket.setEncoding("utf8");
    socket.setTimeout(3000);

    socket.on("connect", () => socket.write(message));
    socket.on("data", chunk => output += chunk);
    socket.on("close", () => resolve(output));
    socket.on("error", reject);

    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("HTTP test timed out"));
    });
  });
}

function request(port, headers = [], body = "") {
  return [
    "GET /healthz HTTP/1.1",
    `Host: 127.0.0.1:${port}`,
    "Connection: close",
    ...headers,
    "",
    body
  ].join("\r\n");
}

test("accepts exact local authority and correct version", async () => {
  await withServer(async port => {
    const response = await fetch(
      `http://127.0.0.1:${port}/healthz`
    );

    assert.equal(response.status, 200);
    assert.equal(
      (await response.json()).version,
      HOSTING_VERSION
    );
  });
});

test("rejects untrusted host and forwarded host claims", async () => {
  await withServer(async port => {
    const response = await rawRequest(port, [
      "GET /healthz HTTP/1.1",
      "Host: untrusted.example",
      `X-Forwarded-Host: 127.0.0.1:${port}`,
      "Connection: close",
      "",
      ""
    ].join("\r\n"));

    assert.match(response, /^HTTP\/1\.1 400 /);
    assert.match(response, /INVALID_HOST/);
  });
});

test("rejects missing and duplicate Host headers", async () => {
  await withServer(async port => {
    const missing = await rawRequest(port, [
      "GET /healthz HTTP/1.1",
      "Connection: close",
      "",
      ""
    ].join("\r\n"));

    assert.match(missing, /^HTTP\/1\.1 400 /);

    const duplicate = await rawRequest(
      port,
      request(port, [`Host: 127.0.0.1:${port}`])
    );

    assert.match(duplicate, /^HTTP\/1\.1 400 /);
  });
});

test("rejects request bodies and closes connection", async () => {
  await withServer(async port => {
    const response = await rawRequest(
      port,
      request(port, ["Content-Length: 4"], "test")
    );

    assert.match(response, /^HTTP\/1\.1 400 /);
    assert.match(response, /REQUEST_BODY_NOT_ALLOWED/);
    assert.match(response, /Connection: close/i);
  });
});

test("accepts explicit empty request bodies", async () => {
  await withServer(async port => {
    const response = await rawRequest(
      port,
      request(port, ["Content-Length: 0"])
    );

    assert.match(response, /^HTTP\/1\.1 200 /);
  });
});

test("rejects transfer encoding", async () => {
  await withServer(async port => {
    const response = await rawRequest(
      port,
      request(
        port,
        ["Transfer-Encoding: chunked"],
        "0\r\n\r\n"
      )
    );

    assert.match(response, /^HTTP\/1\.1 400 /);
  });
});

test("rejects unsupported expectations", async () => {
  await withServer(async port => {
    for (const value of ["100-continue", "unsupported"]) {
      const response = await rawRequest(
        port,
        request(port, [
          `Expect: ${value}`,
          "Content-Length: 4"
        ])
      );

      assert.match(response, /^HTTP\/1\.1 417 /);
      assert.doesNotMatch(response, /100 Continue/);
    }
  });
});

test("enforces explicit header count limit", async () => {
  await withServer(async port => {
    const headers = Array.from(
      { length: 48 },
      (_, index) => `X-Test-${index}: value`
    );

    const accepted = await rawRequest(
      port,
      request(port, headers)
    );

    assert.match(accepted, /^HTTP\/1\.1 200 /);

    const rejected = await rawRequest(
      port,
      request(port, [...headers, "X-Extra: value"])
    );

    assert.match(rejected, /^HTTP\/1\.1 431 /);
    assert.match(rejected, /TOO_MANY_HEADERS/);
  });
});

test("rejects protocol upgrades and CONNECT tunnels", async () => {
  await withServer(async port => {
    const upgrade = await rawRequest(port, [
      "GET / HTTP/1.1",
      `Host: 127.0.0.1:${port}`,
      "Connection: Upgrade",
      "Upgrade: websocket",
      "",
      ""
    ].join("\r\n"));

    assert.equal(upgrade, "");

    const tunnel = await rawRequest(port, [
      `CONNECT 127.0.0.1:${port} HTTP/1.1`,
      `Host: 127.0.0.1:${port}`,
      "",
      ""
    ].join("\r\n"));

    assert.equal(tunnel, "");
  });
});

test("rejects further requests on rejected connections", async () => {
  await withServer(async port => {
    const first = [
      "GET /healthz HTTP/1.1",
      "Host: untrusted.example",
      "",
      ""
    ].join("\r\n");

    const response = await rawRequest(
      port,
      first + request(port)
    );

    assert.match(response, /^HTTP\/1\.1 400 /);
    assert.doesNotMatch(response, /HTTP\/1\.1 200 /);
  });
});
