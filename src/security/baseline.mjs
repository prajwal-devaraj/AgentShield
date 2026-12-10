import { sha256, verifyIntegrity } from "./integrity.mjs";

function normalizeResource(value) {
  if (typeof value !== "string") {
    return null;
  }

  try {
    const url = new URL(value);

    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.hash
    ) {
      return null;
    }

    return url.href;
  } catch {
    return null;
  }
}

export async function createBaseline(resourceUrl, bytes) {
  const resource = normalizeResource(resourceUrl);

  if (!resource) {
    throw new TypeError("Invalid resource URL");
  }

  return Object.freeze({
    version: 1,
    resource,
    algorithm: "SHA-256",
    fingerprint: await sha256(bytes)
  });
}

export async function verifyResource(resourceUrl, bytes, baseline) {
  const resource = normalizeResource(resourceUrl);

  if (!resource) {
    return {
      verified: false,
      reason: "INVALID_RESOURCE"
    };
  }

  if (baseline === undefined || baseline === null) {
    return {
      verified: false,
      reason: "MISSING_BASELINE"
    };
  }

  if (
    typeof baseline !== "object" ||
    Array.isArray(baseline) ||
    baseline.version !== 1 ||
    baseline.algorithm !== "SHA-256" ||
    normalizeResource(baseline.resource) !== baseline.resource
  ) {
    return {
      verified: false,
      reason: "INVALID_BASELINE"
    };
  }

  if (resource !== baseline.resource) {
    return {
      verified: false,
      reason: "RESOURCE_MISMATCH"
    };
  }

  const report = await verifyIntegrity(
    bytes,
    baseline.fingerprint
  );

  return { ...report, resource };
}
