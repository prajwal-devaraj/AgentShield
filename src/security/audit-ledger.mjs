import { sha256 } from "./integrity.mjs";

const GENESIS = "0".repeat(64);
const MAX_ENTRIES = 4096;

const eventTypes = new Set([
  "ACTION_REQUESTED",
  "APPROVAL_REQUESTED",
  "ACTION_EXECUTED",
  "ACTION_FAILED",
  "ACTION_BLOCKED",
  "APPROVAL_REQUIRED",
  "APPROVAL_ISSUED",
  "APPROVAL_REVOKED",
  "APPROVAL_REJECTED",
  "PRIVACY_BLOCKED",
  "INTEGRITY_FAILED"
]);

function isHash(value) {
  return typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value);
}

function isTimestamp(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

async function hashEntry(entry) {
  const serialized = JSON.stringify([
    1,
    entry.sequence,
    entry.timestamp,
    entry.event,
    entry.previousHash
  ]);

  return sha256(new TextEncoder().encode(serialized));
}

export function createAuditLedger({
  clock = () => Date.now(),
  capacity = MAX_ENTRIES
} = {}) {
  if (
    typeof clock !== "function" ||
    !Number.isSafeInteger(capacity) ||
    capacity < 1 ||
    capacity > MAX_ENTRIES
  ) {
    throw new TypeError("Invalid ledger configuration");
  }

  const entries = [];
  let tail = Promise.resolve();

  async function append(event) {
    if (!eventTypes.has(event)) {
      throw new TypeError("Unsupported audit event");
    }

    const pending = tail.then(async () => {
      if (entries.length >= capacity) {
        throw new Error("Audit ledger capacity exceeded");
      }

      const timestamp = clock();

      if (!isTimestamp(timestamp)) {
        throw new Error("Invalid audit timestamp");
      }

      const entry = {
        version: 1,
        sequence: entries.length + 1,
        timestamp,
        event,
        previousHash:
          entries.at(-1)?.hash ?? GENESIS
      };

      entry.hash = await hashEntry(entry);

      Object.freeze(entry);
      entries.push(entry);

      return entry;
    });

    tail = pending.catch(() => {});

    return pending;
  }

  function snapshot() {
    return Object.freeze([...entries]);
  }

  function checkpoint() {
    return Object.freeze({
      count: entries.length,
      head: entries.at(-1)?.hash ?? GENESIS
    });
  }

  function exportJSON() {
    return JSON.stringify({
      version: 1,
      entries: snapshot(),
      checkpoint: checkpoint()
    }, null, 2);
  }

  return Object.freeze({
    append,
    snapshot,
    checkpoint,
    exportJSON
  });
}

export async function verifyAuditLedger(
  entries,
  expectedCheckpoint
) {
  function invalid(reason, sequence = null) {
    return { valid: false, reason, sequence };
  }

  if (
    !Array.isArray(entries) ||
    entries.length > MAX_ENTRIES
  ) {
    return invalid("INVALID_LEDGER");
  }

  let records;
  let checkpoint;

  try {
    records = entries.map(entry => {
      if (
        !entry ||
        typeof entry !== "object" ||
        Array.isArray(entry) ||
        Object.keys(entry).length !== 6
      ) {
        throw new TypeError("Invalid record");
      }

      return {
        version: entry.version,
        sequence: entry.sequence,
        timestamp: entry.timestamp,
        event: entry.event,
        previousHash: entry.previousHash,
        hash: entry.hash
      };
    });

    if (expectedCheckpoint !== undefined) {
      checkpoint = {
        count: expectedCheckpoint.count,
        head: expectedCheckpoint.head
      };

      if (
        !Number.isSafeInteger(checkpoint.count) ||
        checkpoint.count < 0 ||
        !isHash(checkpoint.head)
      ) {
        return invalid("INVALID_CHECKPOINT");
      }
    }
  } catch {
    return invalid("INVALID_LEDGER");
  }

  let previousHash = GENESIS;

  for (let index = 0; index < records.length; index++) {
    const entry = records[index];
    const sequence = index + 1;

    if (
      !entry ||
      entry.version !== 1 ||
      entry.sequence !== sequence ||
      !isTimestamp(entry.timestamp) ||
      !eventTypes.has(entry.event) ||
      !isHash(entry.hash) ||
      !isHash(entry.previousHash)
    ) {
      return invalid("INVALID_ENTRY", sequence);
    }

    if (entry.previousHash !== previousHash) {
      return invalid("CHAIN_BROKEN", sequence);
    }

    if (await hashEntry(entry) !== entry.hash) {
      return invalid("HASH_MISMATCH", sequence);
    }

    previousHash = entry.hash;
  }

  if (
    checkpoint &&
    (
      checkpoint.count !== records.length ||
      checkpoint.head !== previousHash
    )
  ) {
    return invalid("CHECKPOINT_MISMATCH");
  }

  return {
    valid: true,
    reason: "CHAIN_VALID",
    count: records.length,
    head: previousHash
  };
}
