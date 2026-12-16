import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { request } from "node:https";
import { createConnection } from "node:net";
import { connect as connectTls } from "node:tls";
import { setTimeout as delay } from "node:timers/promises";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

const directory = process.env.AGENTSHIELD_TLS_LAB;

assert.ok(directory, "TLS laboratory directory required");

const key = readFileSync(join(directory, "server-key.pem"));
const cert = readFileSync(join(directory, "server-cert.pem"));

async function withServer(operation, options = {}) {
  const server = createHostingServer({
    tlsCredentials: { key, cert },
    ...options
  });

  const sockets = new Set();

  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const port = server.address().port;

  function send(overrides = {}) {
    return new Promise((resolve, reject) => {
      const req = request({
        hostname: "127.0.0.1",
        port,
        path: "/healthz",
        method: "GET",
        ca: cert,
        agent: false,
        rejectUnauthorized: true,
        signal: AbortSignal.timeout(5000),
        headers: { Connection: "close" },
        ...overrides
      }, response => {
        const protocol = response.socket.getProtocol();
        const authorized = response.socket.authorized;
        const encrypted = response.socket.encrypted;

        let body = "";

        response.setEncoding("utf8");
        response.on("data", chunk => body += chunk);
        response.on("error", reject);

        response.on("end", () => resolve({
          status: response.statusCode,
          headers: response.headers,
          protocol,
          authorized,
          encrypted,
          body
        }));
      });

      req.on("error", reject);
      req.end();
    });
  }

  try {
    await operation(send, server);
  } finally {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();

      for (const socket of sockets) {
        socket.destroy();
      }
    });
  }
}

for (const version of ["TLSv1.2", "TLSv1.3"]) {
  test(`accepts verified ${version} connections`, async () => {
    await withServer(async send => {
      const result = await send({
        minVersion: version,
        maxVersion: version
      });

      assert.equal(result.status, 200);
      assert.equal(result.protocol, version);
      assert.equal(result.authorized, true);
      assert.equal(result.encrypted, true);
      assert.equal(JSON.parse(result.body).status, "healthy");
    });
  });
}

test("rejects untrusted server certificates", async () => {
  await withServer(async send => {
    await assert.rejects(
      () => send({ ca: [] }),
      { code: "DEPTH_ZERO_SELF_SIGNED_CERT" }
    );
  });
});

test("rejects incorrect certificate hostnames", async () => {
  await withServer(async send => {
    await assert.rejects(
      () => send({ servername: "untrusted.example" }),
      { code: "ERR_TLS_CERT_ALTNAME_INVALID" }
    );
  });
});

test("rejects legacy TLS 1.1 negotiation", async () => {
  await withServer(async send => {
    await assert.rejects(
      () => send({
        minVersion: "TLSv1.1",
        maxVersion: "TLSv1.1",
        ciphers: "DEFAULT@SECLEVEL=0"
      }),
      error => (
        error.code === "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION" ||
        (
          error.code === "EPROTO" &&
          /alert protocol version/i.test(error.message)
        )
      )
    );
  });
});

test("rejects invalid HTTP authority over HTTPS", async () => {
  await withServer(async send => {
    const result = await send({
      servername: "localhost",
      headers: {
        Host: "untrusted.example",
        Connection: "close"
      }
    });

    assert.equal(result.authorized, true);
    assert.equal(result.encrypted, true);
    assert.equal(result.status, 400);
    assert.equal(JSON.parse(result.body).error, "INVALID_HOST");
  });
});

test("preserves global request limits over HTTPS", async () => {
  await withServer(async send => {
    assert.equal((await send()).status, 200);
    assert.equal((await send()).status, 200);

    const rejected = await send();

    assert.equal(rejected.status, 429);
    assert.equal(rejected.headers["retry-after"], "1");
    assert.equal(rejected.headers["connection"], "close");
  }, {
    rateLimit: {
      capacity: 10,
      globalCapacity: 2,
      globalRefillPerSecond: 1,
      clock: () => 0
    }
  });
});

test("preserves HEAD semantics and security headers", async () => {
  await withServer(async send => {
    const result = await send({ method: "HEAD" });

    assert.equal(result.status, 200);
    assert.equal(result.body, "");
    assert.equal(result.headers["cache-control"], "no-store");
    assert.equal(result.headers["x-content-type-options"], "nosniff");
    assert.equal(result.headers["x-frame-options"], "DENY");
  });
});

test("rejects incomplete TLS credentials", () => {
  for (const credentials of [
    {},
    { key },
    { cert },
    { key: "invalid", cert }
  ]) {
    assert.throws(
      () => createHostingServer({
        tlsCredentials: credentials
      }),
      /Invalid local TLS configuration/
    );
  }
});


async function openPeer(server, encrypted = false) {
  const accepted = once(server, "connection", {
    signal: AbortSignal.timeout(3000)
  });

  const options = {
    host: "127.0.0.1",
    port: server.address().port
  };

  const socket = encrypted
    ? connectTls({
        ...options,
        ca: cert,
        rejectUnauthorized: true
      })
    : createConnection(options);

  socket.on("error", () => {});

  try {
    if (encrypted) {
      await Promise.all([
        accepted,
        once(socket, "secureConnect", {
          signal: AbortSignal.timeout(3000)
        })
      ]);

      assert.equal(socket.authorized, true);
    } else {
      await accepted;
    }

    return socket;
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

function waitForClose(socket, timeoutMs = 3000) {
  if (socket.closed) return Promise.resolve();

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.removeListener("close", onClose);
      reject(new Error("Socket closure deadline exceeded"));
    }, timeoutMs);

    function onClose() {
      clearTimeout(timer);
      resolve();
    }

    socket.once("close", onClose);
  });
}

async function waitForNoConnections(server) {
  for (let i = 0; i < 40; i++) {
    const count = await new Promise((resolve, reject) => {
      server.getConnections((error, count) => {
        if (error) reject(error);
        else resolve(count);
      });
    });

    if (count === 0) return;

    await delay(50);
  }

  throw new Error("Server connection capacity not released");
}

test("bounds pending TLS handshakes", async () => {
  await withServer(async (send, server) => {
    const first = await openPeer(server);

    try {
      const second = await openPeer(server);

      try {
        await waitForClose(second, 2000);

        assert.equal(first.destroyed, false);
      } finally {
        second.destroy();
      }
    } finally {
      first.destroy();
    }

    await waitForNoConnections(server);

    assert.equal((await send()).status, 200);
  }, {
    connectionLimits: {
      maxConnections: 2,
      maxPerIp: 1
    }
  });
});

test("bounds established encrypted connections", async () => {
  await withServer(async (send, server) => {
    const first = await openPeer(server, true);

    try {
      const second = await openPeer(server);

      try {
        await waitForClose(second, 2000);

        assert.equal(first.destroyed, false);
        assert.equal(first.authorized, true);
      } finally {
        second.destroy();
      }
    } finally {
      first.destroy();
    }

    await waitForNoConnections(server);

    assert.equal((await send()).status, 200);
  }, {
    connectionLimits: {
      maxConnections: 2,
      maxPerIp: 1
    }
  });
});

test("terminates idle encrypted connections", async () => {
  await withServer(async (send, server) => {
    const socket = await openPeer(server, true);

    try {
      assert.equal(socket.destroyed, false);
      await waitForClose(socket, 3500);
    } finally {
      socket.destroy();
    }
  }, {
    idleTimeoutMs: 500,
    maxConnectionLifetimeMs: 10000
  });
});

test("enforces encrypted connection lifetime", async () => {
  await withServer(async (send, server) => {
    const socket = await openPeer(server, true);

    try {
      assert.equal(socket.destroyed, false);
      await waitForClose(socket, 3500);
    } finally {
      socket.destroy();
    }
  }, {
    idleTimeoutMs: 10000,
    maxConnectionLifetimeMs: 1000
  });
});

test("terminates incomplete TLS handshakes", async () => {
  await withServer(async (send, server) => {
    const socket = await openPeer(server);

    try {
      await waitForClose(socket, 8000);
    } finally {
      socket.destroy();
    }

    await waitForNoConnections(server);

    assert.equal((await send()).status, 200);
  }, {
    idleTimeoutMs: 12000,
    maxConnectionLifetimeMs: 15000
  });
});
