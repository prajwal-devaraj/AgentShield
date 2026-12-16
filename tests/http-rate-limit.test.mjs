import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

async function withServer(operation) {
  let now = 0;

  const server = createHostingServer({
    rateLimit: {
      capacity: 3,
      refillPerSecond: 1,
      maxClients: 10,
      idleMs: 5000,
      clock: () => now
    }
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const base =
    `http://127.0.0.1:${server.address().port}`;

  async function send(path = "/healthz", options = {}) {
    const response = await fetch(base + path, {
      ...options,
      headers: {
        ...options.headers,
        Connection: "close"
      }
    });

    return {
      status: response.status,
      headers: response.headers,
      body: await response.text()
    };
  }

  try {
    await operation(send, ms => now += ms);
  } finally {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
}

test("HTTP limiter enforces burst capacity and retry guidance", async () => {
  await withServer(async send => {
    for (let i = 0; i < 3; i++) {
      assert.equal((await send()).status, 200);
    }

    const blocked = await send();

    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "1");
    assert.equal(blocked.headers.get("connection"), "close");

    assert.equal(
      JSON.parse(blocked.body).error,
      "RATE_LIMIT_EXCEEDED"
    );
  });
});

test("forwarded IP claims cannot bypass rate limits", async () => {
  await withServer(async send => {
    for (let i = 1; i <= 4; i++) {
      const response = await send("/healthz", {
        headers: {
          "X-Forwarded-For": `192.0.2.${i}`,
          "X-Real-IP": `198.51.100.${i}`
        }
      });

      assert.equal(response.status, i <= 3 ? 200 : 429);
    }
  });
});

test("HTTP service recovers after token replenishment", async () => {
  await withServer(async (send, advance) => {
    for (let i = 0; i < 3; i++) {
      await send();
    }

    assert.equal((await send()).status, 429);

    advance(1000);

    assert.equal((await send()).status, 200);
    assert.equal((await send()).status, 429);
  });
});

test("HEAD requests share the request budget", async () => {
  await withServer(async send => {
    for (let i = 0; i < 3; i++) {
      const response = await send("/healthz", {
        method: "HEAD"
      });

      assert.equal(response.status, 200);
      assert.equal(response.body, "");
    }

    const blocked = await send("/healthz", {
      method: "HEAD"
    });

    assert.equal(blocked.status, 429);
    assert.equal(blocked.body, "");
  });
});

test("unknown routes consume the same request budget", async () => {
  await withServer(async send => {
    for (let i = 0; i < 3; i++) {
      assert.equal(
        (await send("/unknown")).status,
        404
      );
    }

    assert.equal((await send()).status, 429);
  });
});

test("concurrent HTTP requests respect burst capacity", async () => {
  await withServer(async send => {
    const responses = await Promise.all(
      Array.from({ length: 8 }, () => send())
    );

    assert.equal(
      responses.filter(r => r.status === 200).length,
      3
    );

    assert.equal(
      responses.filter(r => r.status === 429).length,
      5
    );
  });
});

test("rate limited responses preserve security headers", async () => {
  await withServer(async send => {
    for (let i = 0; i < 3; i++) {
      await send();
    }

    const response = await send();

    assert.equal(response.status, 429);

    assert.equal(
      response.headers.get("cache-control"),
      "no-store"
    );

    assert.equal(
      response.headers.get("x-content-type-options"),
      "nosniff"
    );

    assert.equal(
      response.headers.get("x-frame-options"),
      "DENY"
    );
  });
});
