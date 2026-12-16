import { isIP } from "node:net";

export function createConnectionGuard({
  maxConnections = 256,
  maxPerIp = 32
} = {}) {
  if (
    !Number.isSafeInteger(maxConnections) ||
    maxConnections < 1 ||
    maxConnections > 65536 ||
    !Number.isSafeInteger(maxPerIp) ||
    maxPerIp < 1 ||
    maxPerIp > maxConnections
  ) {
    throw new TypeError("Invalid connection limits");
  }

  const clients = new Map();
  let active = 0;

  function acquire(address) {
    if (
      typeof address !== "string" ||
      isIP(address) === 0
    ) {
      return null;
    }

    const count = clients.get(address) ?? 0;

    if (
      active >= maxConnections ||
      count >= maxPerIp
    ) {
      return null;
    }

    active += 1;
    clients.set(address, count + 1);

    let released = false;

    return function release() {
      if (released) return false;

      released = true;
      active -= 1;

      const remaining = clients.get(address) - 1;

      if (remaining === 0) {
        clients.delete(address);
      } else {
        clients.set(address, remaining);
      }

      return true;
    };
  }

  function getStats() {
    return Object.freeze({
      activeConnections: active,
      trackedClients: clients.size,
      maxConnections,
      maxPerIp
    });
  }

  return Object.freeze({
    acquire,
    getStats
  });
}
