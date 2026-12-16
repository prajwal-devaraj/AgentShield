import test from "node:test";
import assert from "node:assert/strict";

import {
  createRateLimiter
} from "../src/hosting/rate-limiter.mjs";

function fixture(options = {}) {
  let now = 0;

  const limiter = createRateLimiter({
    capacity: 3,
    refillPerSecond: 1,
    maxClients: 2,
    idleMs: 5000,
    clock: () => now,
    ...options
  });

  return {
    limiter,
    advance: ms => now += ms,
    setTime: value => now = value
  };
}

const client = "127.0.0.1";

test("allows exactly the configured burst capacity", () => {
  const { limiter } = fixture();

  for (let i = 0; i < 3; i++) {
    assert.equal(limiter.consume(client).allowed, true);
  }

  assert.equal(limiter.consume(client).allowed, false);
});

test("returns retry guidance when tokens are exhausted", () => {
  const { limiter } = fixture();

  for (let i = 0; i < 3; i++) {
    limiter.consume(client);
  }

  assert.deepEqual(limiter.consume(client), {
    allowed: false,
    retryAfter: 1
  });
});

test("replenishes tokens according to elapsed time", () => {
  const { limiter, advance } = fixture();

  for (let i = 0; i < 3; i++) {
    limiter.consume(client);
  }

  advance(500);
  assert.equal(limiter.consume(client).allowed, false);

  advance(500);
  assert.equal(limiter.consume(client).allowed, true);
  assert.equal(limiter.consume(client).allowed, false);
});

test("never replenishes beyond burst capacity", () => {
  const { limiter, advance } = fixture();

  limiter.consume(client);
  advance(4000);

  for (let i = 0; i < 3; i++) {
    assert.equal(limiter.consume(client).allowed, true);
  }

  assert.equal(limiter.consume(client).allowed, false);
});

test("isolates independent client addresses", () => {
  const { limiter } = fixture();

  for (let i = 0; i < 3; i++) {
    limiter.consume(client);
  }

  assert.equal(limiter.consume(client).allowed, false);
  assert.equal(limiter.consume("127.0.0.2").allowed, true);
});

test("bounds client storage without evicting active records", () => {
  const { limiter } = fixture();

  limiter.consume(client);
  limiter.consume("127.0.0.2");

  assert.equal(limiter.consume("127.0.0.3").allowed, false);
  assert.equal(limiter.getStats().trackedClients, 2);
  assert.equal(limiter.consume(client).allowed, true);
});

test("reclaims expired client records", () => {
  const { limiter, advance } = fixture();

  limiter.consume(client);
  limiter.consume("127.0.0.2");

  advance(5000);

  assert.equal(limiter.consume("127.0.0.3").allowed, true);
  assert.equal(limiter.getStats().trackedClients, 1);
});

test("preserves active clients during expiration cleanup", () => {
  const { limiter, advance } = fixture();

  limiter.consume(client);
  limiter.consume("127.0.0.2");

  advance(3000);
  limiter.consume(client);

  advance(2000);
  limiter.consume("127.0.0.3");

  assert.equal(limiter.getStats().trackedClients, 2);
  assert.equal(limiter.consume(client).allowed, true);
});

test("prevents token creation after clock rollback", () => {
  const { limiter, setTime } = fixture();

  setTime(1000);

  for (let i = 0; i < 3; i++) {
    limiter.consume(client);
  }

  setTime(500);
  assert.equal(limiter.consume(client).allowed, false);

  setTime(1000);
  assert.equal(limiter.consume(client).allowed, false);

  setTime(2000);
  assert.equal(limiter.consume(client).allowed, true);
});

test("rejects invalid client identities without allocating records", () => {
  const { limiter } = fixture();

  for (const address of [
    null,
    "",
    "untrusted.example",
    "127.0.0.1:8093"
  ]) {
    assert.equal(limiter.consume(address).allowed, false);
  }

  assert.equal(limiter.getStats().trackedClients, 0);
});

test("rejects invalid configuration", () => {
  for (const options of [
    { capacity: 0 },
    { refillPerSecond: 0 },
    { maxClients: 0 },
    { maxClients: 65537 },
    { idleMs: 1 },
    { clock: null }
  ]) {
    assert.throws(
      () => createRateLimiter(options),
      /Invalid rate limiter configuration/
    );
  }
});

test("protects returned decisions and statistics from mutation", () => {
  const { limiter } = fixture();

  assert.equal(
    Object.isFrozen(limiter.consume(client)),
    true
  );

  assert.equal(
    Object.isFrozen(limiter.getStats()),
    true
  );

  assert.equal(Object.isFrozen(limiter), true);
});

test("enforces a shared budget across independent clients", () => {
  const { limiter } = fixture({
    globalCapacity: 3,
    globalRefillPerSecond: 1
  });

  assert.equal(limiter.consume("127.0.0.1").allowed, true);
  assert.equal(limiter.consume("127.0.0.2").allowed, true);
  assert.equal(limiter.consume("127.0.0.2").allowed, true);
  assert.equal(limiter.consume("127.0.0.1").allowed, false);
});

test("replenishes the global request budget", () => {
  const { limiter, advance } = fixture({
    globalCapacity: 2,
    globalRefillPerSecond: 1
  });

  limiter.consume("127.0.0.1");
  limiter.consume("127.0.0.2");

  assert.equal(limiter.consume("127.0.0.1").allowed, false);

  advance(1000);

  assert.equal(limiter.consume("127.0.0.1").allowed, true);
  assert.equal(limiter.consume("127.0.0.2").allowed, false);
});

test("per-IP rejection does not spend global tokens", () => {
  const { limiter } = fixture({
    capacity: 1,
    globalCapacity: 2,
    globalRefillPerSecond: 1
  });

  assert.equal(limiter.consume("127.0.0.1").allowed, true);
  assert.equal(limiter.consume("127.0.0.1").allowed, false);
  assert.equal(limiter.consume("127.0.0.2").allowed, true);
});

test("global rejection does not allocate new client records", () => {
  const { limiter } = fixture({
    globalCapacity: 1,
    globalRefillPerSecond: 1
  });

  limiter.consume("127.0.0.1");

  assert.equal(limiter.consume("127.0.0.2").allowed, false);
  assert.equal(limiter.getStats().trackedClients, 1);
});

test("rejects unsafe global budget configuration", () => {
  for (const options of [
    { globalCapacity: 0 },
    { globalCapacity: 100001 },
    { globalCapacity: Infinity },
    { globalRefillPerSecond: 0 },
    { globalRefillPerSecond: -1 },
    { globalRefillPerSecond: 100001 }
  ]) {
    assert.throws(
      () => createRateLimiter(options),
      /Invalid rate limiter configuration/
    );
  }
});
