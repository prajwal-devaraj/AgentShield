const MAX_BYTES = 65536;
const MAX_DEPTH = 32;
const MAX_NODES = 10000;
const REDACTED = "[REDACTED]";

const secretFields = new Set([
  "password", "passwd", "passphrase",
  "secret", "clientsecret", "apikey",
  "accesskey", "accesstoken", "refreshtoken",
  "idtoken", "token", "authorization",
  "cookie", "setcookie", "privatekey",
  "credential", "credentials", "cvv", "cvc"
]);

const personalFields = new Set([
  "ssn", "socialsecuritynumber",
  "email", "emailaddress",
  "phone", "phonenumber",
  "creditcard", "cardnumber",
  "passportnumber"
]);

function classifyField(key) {
  const normalized = key.toLowerCase()
    .replace(/[^a-z0-9]/g, "");

  if (secretFields.has(normalized)) {
    return "SECRET_FIELD";
  }

  if (personalFields.has(normalized)) {
    return "PERSONAL_FIELD";
  }

  return null;
}

function classifyText(value) {
  if (/\bBearer[ \t]+[A-Za-z0-9._~+\/=-]+/i.test(value)) {
    return "BEARER_TOKEN";
  }

  if (/\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,24}\b/i.test(value)) {
    return "EMAIL_PATTERN";
  }

  if (/\b\d{3}-\d{2}-\d{4}\b/.test(value)) {
    return "SSN_PATTERN";
  }

  return null;
}

function invalid(reason) {
  return {
    valid: false,
    reason,
    sensitive: null,
    findings: [],
    preview: null
  };
}

export function inspectPrivacy(raw) {
  if (
    typeof raw !== "string" ||
    !raw.isWellFormed()
  ) {
    return invalid("INVALID_INPUT");
  }

  if (
    raw.length > MAX_BYTES ||
    new TextEncoder().encode(raw).byteLength > MAX_BYTES
  ) {
    return invalid("PAYLOAD_TOO_LARGE");
  }

  let parsed;

  try {
    parsed = JSON.parse(raw);
  } catch {
    return invalid("INVALID_JSON");
  }

  const counts = new Map();
  let nodes = 0;

  function report(code) {
    counts.set(code, (counts.get(code) || 0) + 1);
  }

  function visit(value, depth) {
    nodes++;

    if (depth > MAX_DEPTH || nodes > MAX_NODES) {
      throw new Error("Inspection limit exceeded");
    }

    if (typeof value === "string") {
      const category = classifyText(value);

      if (category) {
        report(category);
        return REDACTED;
      }

      return value;
    }

    if (Array.isArray(value)) {
      return value.map(item => visit(item, depth + 1));
    }

    if (value !== null && typeof value === "object") {
      const output = Object.create(null);

      for (const [key, item] of Object.entries(value)) {
        const keyPattern = classifyText(key);

        if (keyPattern) {
          report("SENSITIVE_KEY");
          continue;
        }

        const category = classifyField(key);

        if (category) {
          report(category);
          output[key] = REDACTED;
        } else {
          output[key] = visit(item, depth + 1);
        }
      }

      return output;
    }

    return value;
  }

  try {
    const sanitized = visit(parsed, 0);

    return {
      valid: true,
      reason: "INSPECTION_COMPLETE",
      sensitive: counts.size > 0,
      findings: Array.from(
        counts,
        ([code, count]) => ({ code, count })
      ),
      preview: JSON.stringify(sanitized)
    };
  } catch {
    return invalid("INSPECTION_LIMIT_EXCEEDED");
  }
}
