import { isIP } from "node:net";
import { performance } from "node:perf_hooks";

export function createRateLimiter({
  capacity = 120,
  refillPerSecond = 20,
  globalCapacity = 600,
  globalRefillPerSecond = 100,
  maxClients = 4096,
  idleMs = 300000,
  clock = () => performance.now()
} = {}) {
  if (
    !Number.isSafeInteger(capacity) ||
    capacity < 1 || capacity > 100000 ||
    !Number.isSafeInteger(refillPerSecond) ||
    refillPerSecond < 1 || refillPerSecond > 100000 ||
    !Number.isSafeInteger(globalCapacity) ||
    globalCapacity < 1 || globalCapacity > 100000 ||
    !Number.isSafeInteger(globalRefillPerSecond) ||
    globalRefillPerSecond < 1 ||
    globalRefillPerSecond > 100000 ||
    !Number.isSafeInteger(maxClients) ||
    maxClients < 1 || maxClients > 65536 ||
    !Number.isSafeInteger(idleMs) ||
    idleMs < Math.ceil(capacity / refillPerSecond * 1000) ||
    idleMs > 86400000 ||
    typeof clock !== "function"
  ) {
    throw new TypeError("Invalid rate limiter configuration");
  }

  const clients = new Map();
  let lastNow = 0;
  let globalTokens = globalCapacity;
  let globalUpdatedAt = 0;

  function consume(address) {
    if (typeof address !== "string" || isIP(address) === 0) {
      return Object.freeze({
        allowed: false,
        retryAfter: 1
      });
    }

    const measured = clock();

    if (!Number.isFinite(measured) || measured < 0) {
      throw new Error("Invalid limiter clock");
    }

    const now = Math.max(lastNow, measured);
    lastNow = now;

    // Records are ordered by their last access.
    // Remove expired records without scanning active clients.
    for (const [key, record] of clients) {
      if (now - record.lastSeen < idleMs) break;
      clients.delete(key);
    }

    globalTokens = Math.min(
      globalCapacity,
      globalTokens +
        (now - globalUpdatedAt) *
        globalRefillPerSecond / 1000
    );

    globalUpdatedAt = now;

    if (globalTokens < 1) {
      return Object.freeze({
        allowed: false,
        retryAfter: Math.max(
          1,
          Math.ceil(
            (1 - globalTokens) / globalRefillPerSecond
          )
        )
      });
    }

    let record = clients.get(address);

    if (!record) {
      if (clients.size >= maxClients) {
        const oldest = clients.values().next().value;

        return Object.freeze({
          allowed: false,
          retryAfter: Math.max(
            1,
            Math.ceil((oldest.lastSeen + idleMs - now) / 1000)
          )
        });
      }

      record = {
        tokens: capacity,
        updatedAt: now,
        lastSeen: now
      };
    }

    const elapsed = now - record.updatedAt;

    record.tokens = Math.min(
      capacity,
      record.tokens + elapsed * refillPerSecond / 1000
    );

    record.updatedAt = now;
    record.lastSeen = now;

    clients.delete(address);
    clients.set(address, record);

    if (record.tokens < 1) {
      return Object.freeze({
        allowed: false,
        retryAfter: Math.max(
          1,
          Math.ceil((1 - record.tokens) / refillPerSecond)
        )
      });
    }

    record.tokens -= 1;
    globalTokens -= 1;

    return Object.freeze({
      allowed: true,
      retryAfter: 0
    });
  }

  function getStats() {
    return Object.freeze({
      trackedClients: clients.size,
      maxClients,
      capacity,
      refillPerSecond,
      globalCapacity,
      globalRefillPerSecond,
      idleMs
    });
  }

  return Object.freeze({ consume, getStats });
}
