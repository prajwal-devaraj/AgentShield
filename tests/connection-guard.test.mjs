import test from "node:test";
import assert from "node:assert/strict";

import {
  createConnectionGuard
} from "../src/hosting/connection-guard.mjs";

function fixture() {
  return createConnectionGuard({
    maxConnections: 3,
    maxPerIp: 2
  });
}

test("accepts valid client connections", () => {
  const guard = fixture();

  assert.equal(
    typeof guard.acquire("127.0.0.1"),
    "function"
  );

  assert.equal(
    guard.getStats().activeConnections,
    1
  );
});

test("enforces per-IP connection limits", () => {
  const guard = fixture();

  assert.ok(guard.acquire("127.0.0.1"));
  assert.ok(guard.acquire("127.0.0.1"));

  assert.equal(
    guard.acquire("127.0.0.1"),
    null
  );
});

test("enforces global connection limits", () => {
  const guard = fixture();

  guard.acquire("127.0.0.1");
  guard.acquire("127.0.0.1");
  guard.acquire("127.0.0.2");

  assert.equal(
    guard.acquire("127.0.0.3"),
    null
  );

  assert.equal(
    guard.getStats().activeConnections,
    3
  );
});

test("isolates independent client addresses", () => {
  const guard = fixture();

  guard.acquire("127.0.0.1");
  guard.acquire("127.0.0.1");

  assert.ok(guard.acquire("127.0.0.2"));
  assert.equal(guard.getStats().trackedClients, 2);
});

test("releases capacity after a connection closes", () => {
  const guard = fixture();

  const release = guard.acquire("127.0.0.1");
  guard.acquire("127.0.0.1");

  assert.equal(guard.acquire("127.0.0.1"), null);
  assert.equal(release(), true);
  assert.ok(guard.acquire("127.0.0.1"));
});

test("prevents duplicate release accounting", () => {
  const guard = fixture();

  const release = guard.acquire("127.0.0.1");

  assert.equal(release(), true);
  assert.equal(release(), false);
  assert.equal(guard.getStats().activeConnections, 0);
});

test("removes inactive client records", () => {
  const guard = fixture();

  const release = guard.acquire("127.0.0.1");

  release();

  assert.equal(guard.getStats().trackedClients, 0);
});

test("rejects invalid client identities", () => {
  const guard = fixture();

  for (const address of [
    null,
    "",
    "untrusted.example",
    "127.0.0.1:8093"
  ]) {
    assert.equal(guard.acquire(address), null);
  }

  assert.equal(guard.getStats().activeConnections, 0);
  assert.equal(guard.getStats().trackedClients, 0);
});

test("rejects unsafe connection configurations", () => {
  for (const options of [
    { maxConnections: 0 },
    { maxConnections: 65537 },
    { maxPerIp: 0 },
    { maxConnections: 2, maxPerIp: 3 }
  ]) {
    assert.throws(
      () => createConnectionGuard(options),
      /Invalid connection limits/
    );
  }
});

test("protects guard statistics from mutation", () => {
  const guard = fixture();

  assert.equal(Object.isFrozen(guard), true);
  assert.equal(Object.isFrozen(guard.getStats()), true);
});
