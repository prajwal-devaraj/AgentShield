import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createConnection } from "node:net";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

async function withServer(options, operation) {
  const server = createHostingServer(options);
  const sockets = new Set();

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const port = server.address().port;

  async function connect() {
    const accepted = new Promise(resolve => {
      server.once("connection", peer => {
        const peerClosed = new Promise(done => {
          peer.once("close", done);
        });

        resolve({ peer, peerClosed });
      });
    });

    const socket = createConnection({
      host: "127.0.0.1",
      port
    });

    sockets.add(socket);

    socket.on("error", () => {});

    const closed = new Promise(resolve => {
      socket.once("close", () => {
        sockets.delete(socket);
        resolve();
      });
    });

    const { peer, peerClosed } = await accepted;

    return {
      socket,
      closed,
      peer,
      peerClosed
    };
  }

  try {
    await operation(connect, port);
  } finally {
    for (const socket of sockets) {
      socket.destroy();
    }

    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
}

test("rejects connections above the per-IP limit", {
  timeout: 5000
}, async () => {
  await withServer({
    connectionLimits: {
      maxConnections: 4,
      maxPerIp: 2
    }
  }, async connect => {
    const first = await connect();
    const second = await connect();
    const third = await connect();

    await third.closed;

    assert.equal(first.peer.destroyed, false);
    assert.equal(second.peer.destroyed, false);
    assert.equal(third.peer.destroyed, true);
  });
});

test("recovers capacity after a socket closes", {
  timeout: 5000
}, async () => {
  await withServer({
    connectionLimits: {
      maxConnections: 2,
      maxPerIp: 1
    }
  }, async connect => {
    const first = await connect();
    const rejected = await connect();

    await rejected.closed;

    first.socket.destroy();
    await first.peerClosed;

    const recovered = await connect();

    assert.equal(recovered.peer.destroyed, false);
  });
});

test("terminates inactive connections", {
  timeout: 5000
}, async () => {
  await withServer({
    idleTimeoutMs: 200,
    maxConnectionLifetimeMs: 4000
  }, async connect => {
    const connection = await connect();

    await connection.closed;

    assert.equal(connection.socket.destroyed, true);
  });
});

test("enforces maximum connection lifetime", {
  timeout: 5000
}, async () => {
  await withServer({
    idleTimeoutMs: 4000,
    maxConnectionLifetimeMs: 200
  }, async connect => {
    const connection = await connect();

    await connection.closed;

    assert.equal(connection.socket.destroyed, true);
  });
});

test("preserves ordinary HTTP requests", {
  timeout: 5000
}, async () => {
  await withServer({
    connectionLimits: {
      maxConnections: 4,
      maxPerIp: 2
    }
  }, async (connect, port) => {
    const response = await fetch(
      `http://127.0.0.1:${port}/healthz`,
      {
        headers: {
          Connection: "close"
        }
      }
    );

    assert.equal(response.status, 200);
    assert.equal((await response.json()).status, "healthy");
  });
});

test("rejects invalid timeout configuration", () => {
  for (const options of [
    { idleTimeoutMs: 0 },
    { idleTimeoutMs: -1 },
    { idleTimeoutMs: 120001 },
    { maxConnectionLifetimeMs: 0 },
    { maxConnectionLifetimeMs: 3600001 }
  ]) {
    assert.throws(
      () => createHostingServer(options),
      /Invalid connection timeout configuration/
    );
  }
});
