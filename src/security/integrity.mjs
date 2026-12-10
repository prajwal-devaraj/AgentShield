export async function sha256(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array content");
  }

  const snapshot = Uint8Array.from(bytes);

  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    snapshot
  );

  return Array.from(
    new Uint8Array(digest),
    byte => byte.toString(16).padStart(2, "0")
  ).join("");
}

export async function verifyIntegrity(bytes, expected) {
  if (!(bytes instanceof Uint8Array)) {
    return {
      verified: false,
      reason: "INVALID_CONTENT"
    };
  }

  if (expected === undefined || expected === null) {
    return {
      verified: false,
      reason: "MISSING_BASELINE"
    };
  }

  if (
    typeof expected !== "string" ||
    expected.length !== 64 ||
    !/^[a-fA-F0-9]{64}$/.test(expected)
  ) {
    return {
      verified: false,
      reason: "INVALID_BASELINE"
    };
  }

  const actual = await sha256(bytes);
  const normalized = expected.toLowerCase();
  const verified = actual === normalized;

  return {
    verified,
    reason: verified
      ? "INTEGRITY_MATCH"
      : "INTEGRITY_MISMATCH",
    algorithm: "SHA-256",
    expected: normalized,
    actual
  };
}
