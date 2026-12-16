import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";

import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync
} from "node:fs";

import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createHostingServer
} from "../src/hosting/http-server.mjs";

const caller = "http://127.0.0.1:8093";

async function withServer(operation) {
  const root = mkdtempSync(
    join(tmpdir(), "native-http-")
  );

  let server;

  try {
    writeFileSync(
      join(root, "index.html"),
      "<html>ServiceDesk</html>"
    );

    writeFileSync(
      join(root, "app.js"),
      "export const ready = true;"
    );

    mkdirSync(join(root, "bridge"));

    writeFileSync(
      join(root, "bridge", "action-bridge.html"),
      "<html>Bridge</html>"
    );

    server = createHostingServer({
      staticDirectory: root,
      bridgeCallerOrigin: caller
    });

    server.listen(0, "127.0.0.1");
    await once(server, "listening");

    const base =
      `http://127.0.0.1:${server.address().port}`;

    await operation(base);

  } finally {
    if (server?.listening) {
      await new Promise(resolve => server.close(resolve));
    }

    rmSync(root, {
      recursive: true,
      force: true
    });
  }
}

test("delivers the actual website HTML", async () => {
  await withServer(async base => {
    const response = await fetch(base);

    assert.equal(response.status, 200);

    assert.equal(
      response.headers.get("content-type"),
      "text/html; charset=utf-8"
    );

    assert.equal(
      await response.text(),
      "<html>ServiceDesk</html>"
    );
  });
});

test("delivers JavaScript with correct MIME type", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/app.js");

    assert.equal(response.status, 200);

    assert.equal(
      response.headers.get("content-type"),
      "text/javascript; charset=utf-8"
    );

    assert.equal(
      await response.text(),
      "export const ready = true;"
    );
  });
});

test("preserves the health endpoint", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/healthz");

    assert.equal(response.status, 200);
    assert.equal((await response.json()).status, "healthy");
  });
});

test("ordinary website pages cannot be framed", async () => {
  await withServer(async base => {
    const response = await fetch(base);

    assert.equal(
      response.headers.get("x-frame-options"),
      "DENY"
    );

    assert.equal(
      response.headers.get("content-security-policy"),
      "frame-ancestors 'none'"
    );

    await response.text();
  });
});

test("bridge permits only its configured framing origin", async () => {
  await withServer(async base => {
    const response = await fetch(
      base + "/bridge/action-bridge.html"
    );

    assert.equal(response.status, 200);

    assert.equal(
      response.headers.get("x-frame-options"),
      null
    );

    assert.equal(
      response.headers.get("content-security-policy"),
      `frame-ancestors ${caller}`
    );

    await response.text();
  });
});

test("CORS is restricted to the configured caller", async () => {
  await withServer(async base => {
    const approved = await fetch(base + "/app.js", {
      headers: { Origin: caller }
    });

    assert.equal(
      approved.headers.get("access-control-allow-origin"),
      caller
    );

    await approved.text();

    const denied = await fetch(base + "/app.js", {
      headers: {
        Origin: "https://untrusted.example.com"
      }
    });

    assert.equal(
      denied.headers.get("access-control-allow-origin"),
      null
    );

    await denied.text();
  });
});

test("HEAD returns asset headers without its body", async () => {
  await withServer(async base => {
    const response = await fetch(base + "/app.js", {
      method: "HEAD"
    });

    assert.equal(response.status, 200);

    assert.ok(
      Number(response.headers.get("content-length")) > 0
    );

    assert.equal(await response.text(), "");
  });
});

test("missing and forbidden resources return 404", async () => {
  await withServer(async base => {
    for (const path of [
      "/missing.js",
      "/.env",
      "/private.pem",
      "/app.js?override=1"
    ]) {
      const response = await fetch(base + path);

      assert.equal(response.status, 404);
      await response.json();
    }
  });
});

test("unsafe bridge origins are rejected", () => {
  for (const origin of [
    "*",
    "http://untrusted.example.com",
    "http://127.0.0.1:9999"
  ]) {
    assert.throws(() => createHostingServer({
      bridgeCallerOrigin: origin
    }));
  }
});

test("serves homepage with approved tracking query", async () => {
  await withServer(async base => {
    const response = await fetch(
      base + "/?utm_source=chatgpt.com"
    );

    assert.equal(response.status, 200);
    assert.equal(await response.text(), "<html>ServiceDesk</html>");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("x-frame-options"), "DENY");
  });
});

test("serves explicit index with approved tracking query", async () => {
  await withServer(async base => {
    const response = await fetch(
      base + "/index.html?utm_source=demo"
    );

    assert.equal(response.status, 200);
    assert.equal(await response.text(), "<html>ServiceDesk</html>");
  });
});

test("tracking parameters cannot bypass protected routes", async () => {
  await withServer(async base => {
    for (const path of [
      "/?override=1",
      "/?utm_source=test&override=1",
      "/app.js?utm_source=test",
      "/healthz?utm_source=test",
      "/bridge/action-bridge.html?utm_source=test"
    ]) {
      const response = await fetch(base + path);

      assert.equal(response.status, 404);
      await response.json();
    }
  });
});
