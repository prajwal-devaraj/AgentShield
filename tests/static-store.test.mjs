import test from "node:test";
import assert from "node:assert/strict";

import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync
} from "node:fs";

import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createStaticStore,
  normalizeRequestPath
} from "../src/hosting/static-store.mjs";

function withFixture(operation) {
  const root = mkdtempSync(
    join(tmpdir(), "agentshield-static-")
  );

  try {
    writeFileSync(
      join(root, "index.html"),
      "<html>AgentShield</html>"
    );

    writeFileSync(
      join(root, "app.js"),
      "export const ready = true;"
    );

    mkdirSync(join(root, ".well-known"));

    writeFileSync(
      join(root, ".well-known", "nsdeploy.json"),
      '{"protocol":"nsdeploy-link/v1"}'
    );

    writeFileSync(
      join(root, ".env"),
      "FICTIONAL_SECRET=not-for-delivery"
    );

    writeFileSync(
      join(root, "private.pem"),
      "fictional-private-key"
    );

    operation(root);

  } finally {
    rmSync(root, {
      recursive: true,
      force: true
    });
  }
}

test("normalizes the website root", () => {
  assert.equal(
    normalizeRequestPath("/"),
    "/index.html"
  );
});

test("accepts approved static paths", () => {
  assert.equal(
    normalizeRequestPath("/runtime/index.js"),
    "/runtime/index.js"
  );

  assert.equal(
    normalizeRequestPath("/.well-known/nsdeploy.json"),
    "/.well-known/nsdeploy.json"
  );
});

test("rejects unsafe request paths", () => {
  const unsafe = [
    null,
    "",
    "index.html",
    "/../private.pem",
    "/runtime/../../private.pem",
    "/%2e%2e/private.pem",
    "/%252e%252e/private.pem",
    "/runtime\\index.js",
    "//untrusted.example",
    "/index.html?override=1",
    "/index.html#fragment",
    "/.git/config",
    "/.env",
    "/file.js:secret",
    "/runtime//index.js",
    "/file.js."
  ];

  for (const path of unsafe) {
    assert.equal(
      normalizeRequestPath(path),
      null,
      String(path)
    );
  }
});

test("loads website resources with correct MIME types", () => {
  withFixture(root => {
    const store = createStaticStore(root);

    const html = store.lookup("/");
    const script = store.lookup("/app.js");

    assert.equal(
      html.contentType,
      "text/html; charset=utf-8"
    );

    assert.equal(
      script.contentType,
      "text/javascript; charset=utf-8"
    );

    assert.equal(
      html.body.toString(),
      "<html>AgentShield</html>"
    );
  });
});

test("supports official discovery resources", () => {
  withFixture(root => {
    const store = createStaticStore(root);

    const asset = store.lookup(
      "/.well-known/nsdeploy.json"
    );

    assert.equal(
      asset.contentType,
      "application/json; charset=utf-8"
    );

    assert.equal(
      JSON.parse(asset.body.toString()).protocol,
      "nsdeploy-link/v1"
    );
  });
});

test("does not deliver hidden files or private keys", () => {
  withFixture(root => {
    const store = createStaticStore(root);

    assert.equal(store.lookup("/.env"), null);
    assert.equal(store.lookup("/private.pem"), null);
    assert.equal(store.lookup("/missing.js"), null);
  });
});

test("protects resource snapshots from mutation", () => {
  withFixture(root => {
    const store = createStaticStore(root);

    store.lookup("/app.js").body.fill(0);

    writeFileSync(
      join(root, "app.js"),
      "modified"
    );

    assert.equal(
      store.lookup("/app.js").body.toString(),
      "export const ready = true;"
    );

    assert.equal(Object.isFrozen(store), true);
  });
});

test("requires a valid website entry point", () => {
  withFixture(root => {
    rmSync(join(root, "index.html"));

    assert.throws(
      () => createStaticStore(root),
      /requires index.html/
    );
  });
});

test("rejects oversized resources", () => {
  withFixture(root => {
    writeFileSync(
      join(root, "large.js"),
      Buffer.alloc(16 * 1024 * 1024 + 1)
    );

    assert.throws(
      () => createStaticStore(root),
      /resource limit exceeded/
    );
  });
});

test("excludes server internals from browser resources", () => {
  withFixture(root => {
    mkdirSync(join(root, "src", "hosting"), {
      recursive: true
    });

    writeFileSync(
      join(root, "src", "hosting", "http-server.mjs"),
      "server internals"
    );

    const store = createStaticStore(root);

    assert.equal(
      store.lookup("/src/hosting/http-server.mjs"),
      null
    );

    assert.equal(store.statistics().files, 3);
    assert.ok(store.statistics().bytes > 0);
  });
});
