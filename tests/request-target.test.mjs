import test from "node:test";
import assert from "node:assert/strict";

import {
  resolveStaticRequestPath
} from "../src/hosting/static-store.mjs";

test("preserves ordinary static routes", () => {
  assert.equal(resolveStaticRequestPath("/"), "/index.html");

  assert.equal(
    resolveStaticRequestPath("/runtime/index.js"),
    "/runtime/index.js"
  );
});

test("allows bounded homepage tracking parameters", () => {
  for (const path of [
    "/?utm_source=chatgpt.com",
    "/index.html?utm_source=demo",
    "/?utm_source=local-test"
  ]) {
    assert.equal(
      resolveStaticRequestPath(path),
      "/index.html"
    );
  }
});

test("rejects unapproved and malformed request targets", () => {
  const invalid = [
    null,
    "",
    "/?override=1",
    "/?utm_source=",
    "/?utm_source=a&utm_source=b",
    "/?utm_source=a&redirect=example.com",
    "/?utm_source=%00",
    "/?utm_source=a#fragment",
    "/?utm_source=" + "a".repeat(65),
    "/../index.html?utm_source=test",
    "/%2e%2e/index.html?utm_source=test",
    "/app.js?utm_source=test",
    "/healthz?utm_source=test",
    "/bridge/action-bridge.html?utm_source=test",
    "//index.html?utm_source=test"
  ];

  for (const path of invalid) {
    assert.equal(
      resolveStaticRequestPath(path),
      null,
      String(path)
    );
  }
});
