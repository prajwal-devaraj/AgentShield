import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

async function withServer(operation) {
  const server = createHostingServer();

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const base =
    `http://127.0.0.1:${server.address().port}`;

  try {
    await operation(base, server);
  } finally {
    await new Promise((resolve, reject) => {
      server.close(error => {
        if (error) reject(error);
        else resolve();
      });
    });
  }
}

test("native hosting engine starts successfully", async () => {
  await withServer(async base => {
    const response = await fetch(base);

    assert.equal(response.status, 200);

    const result = await response.json();

    assert.equal(result.product, "AgentShield");
    assert.equal(result.status, "running");
  });
});

test("health endpoint reports engine availability", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/healthz");
    const result = await response.json();

    assert.equal(response.status, 200);
    assert.equal(result.status, "healthy");
  });
});

test("unknown routes return 404", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/unknown");

    assert.equal(response.status, 404);
    assert.equal((await response.json()).error, "NOT_FOUND");
  });
});

test("unauthorized HTTP methods are rejected", async () => {
  await withServer(async base => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const response = await fetch(base, { method });

      assert.equal(response.status, 405);
      assert.equal(response.headers.get("allow"), "GET, HEAD");
      await response.json();
    }
  });
});

test("HEAD requests return no response body", async () => {
  await withServer(async base => {
    const response = await fetch(base, {
      method: "HEAD"
    });

    assert.equal(response.status, 200);
    assert.equal(await response.text(), "");
  });
});

test("security response headers are present", async () => {
  await withServer(async base => {
    const response = await fetch(base);

    assert.equal(
      response.headers.get("x-content-type-options"),
      "nosniff"
    );

    assert.equal(
      response.headers.get("x-frame-options"),
      "DENY"
    );

    assert.equal(
      response.headers.get("cache-control"),
      "no-store"
    );

    assert.equal(
      response.headers.get("referrer-policy"),
      "no-referrer"
    );

    await response.json();
  });
});

test("unrecognized query routes are rejected", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/healthz?override=1");

    assert.equal(response.status, 404);
    await response.json();
  });
});

test("development listener remains on loopback", async () => {
  await withServer(async (base, server) => {
    assert.equal(server.address().address, "127.0.0.1");
    assert.equal(server.maxHeadersCount, 50);
    assert.equal(server.maxRequestsPerSocket, 100);
    assert.equal(server.requestTimeout, 10000);
  });
});
