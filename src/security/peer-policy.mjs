export function evaluatePeer(destination, allowedOrigins = []) {
  if (!Array.isArray(allowedOrigins)) {
    return { allowed: false, reason: "INVALID_POLICY" };
  }

  if (typeof destination !== "string") {
    return { allowed: false, reason: "INVALID_DESTINATION" };
  }

  let url;

  try {
    url = new URL(destination);
  } catch {
    return { allowed: false, reason: "INVALID_DESTINATION" };
  }

  if (url.protocol !== "https:") {
    return { allowed: false, reason: "INSECURE_PROTOCOL" };
  }

  if (url.username || url.password) {
    return { allowed: false, reason: "EMBEDDED_CREDENTIALS" };
  }

  if (!allowedOrigins.includes(url.origin)) {
    return { allowed: false, reason: "ORIGIN_NOT_ALLOWED" };
  }

  return {
    allowed: true,
    reason: "ORIGIN_ALLOWED",
    origin: url.origin
  };
}
