const MAX_MANIFEST_BYTES = 256 * 1024;

function isRecord(value) {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value);
}

function hasText(value) {
  return typeof value === "string" && value.trim().length > 0;
}

export function inspectManifest(raw, manifestUrl) {
  const findings = [];

  function report(severity, code, path) {
    findings.push({ severity, code, path });
  }

  function result(networkCount = 0) {
    return {
      valid: !findings.some(item => item.severity === "error"),
      networkCount,
      findings
    };
  }

  if (typeof raw !== "string") {
    report("error", "INVALID_INPUT", "$");
    return result();
  }

  if (new TextEncoder().encode(raw).byteLength > MAX_MANIFEST_BYTES) {
    report("error", "MANIFEST_TOO_LARGE", "$");
    return result();
  }

  let manifest;

  try {
    manifest = JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch {
    report("error", "INVALID_JSON", "$");
    return result();
  }

  if (!isRecord(manifest)) {
    report("error", "INVALID_MANIFEST", "$");
    return result();
  }

  let base;

  try {
    base = new URL(manifestUrl);

    if (
      !["https:", "http:"].includes(base.protocol) ||
      base.username || base.password
    ) {
      throw new Error("Invalid manifest URL");
    }
  } catch {
    report("error", "INVALID_MANIFEST_URL", "$");
    return result();
  }

  if (base.protocol !== "https:") {
    report("warning", "INSECURE_MANIFEST_ORIGIN", "$");
  }

  function inspectReference(value, path) {
    if (!hasText(value)) {
      report("error", "MISSING_REFERENCE", path);
      return;
    }

    let url;

    try {
      url = new URL(value, base);
    } catch {
      report("error", "INVALID_REFERENCE", path);
      return;
    }

    if (
      !["https:", "http:"].includes(url.protocol) ||
      url.username || url.password
    ) {
      report("error", "UNSAFE_REFERENCE", path);
      return;
    }

    if (url.protocol !== "https:") {
      report("warning", "INSECURE_REFERENCE", path);
    }

    if (url.origin !== base.origin) {
      report("warning", "CROSS_ORIGIN_REFERENCE", path);
    }
  }

  if (!Array.isArray(manifest.networks) ||
      manifest.networks.length === 0) {
    report("error", "MISSING_NETWORKS", "networks");
    return result();
  }

  const names = new Set();

  manifest.networks.forEach((network, index) => {
    const path = `networks[${index}]`;

    if (!isRecord(network)) {
      report("error", "INVALID_NETWORK", path);
      return;
    }

    if (!hasText(network.name)) {
      report("error", "MISSING_NETWORK_NAME", `${path}.name`);
    } else {
      if (names.has(network.name)) {
        report("error", "DUPLICATE_NETWORK", `${path}.name`);
      }

      names.add(network.name);
    }

    if (!hasText(network.front_man)) {
      report("error", "MISSING_FRONT_MAN", `${path}.front_man`);
    }

    inspectReference(network.hocon, `${path}.hocon`);
  });

  if (manifest.allowed_peers !== undefined) {
    if (!Array.isArray(manifest.allowed_peers)) {
      report("error", "INVALID_PEER_LIST", "allowed_peers");
    } else {
      manifest.allowed_peers.forEach((peer, index) => {
        const path = `allowed_peers[${index}]`;

        try {
          if (!hasText(peer)) {
            throw new Error("Invalid peer");
          }

          const url = new URL(peer);

          if (
            !["https:", "http:"].includes(url.protocol) ||
            url.username || url.password ||
            url.pathname !== "/" ||
            url.search || url.hash
          ) {
            throw new Error("Expected an origin");
          }

          if (url.protocol !== "https:") {
            report("warning", "INSECURE_PEER", path);
          }
        } catch {
          report("error", "INVALID_PEER_ORIGIN", path);
        }
      });
    }
  }

  if (manifest.peer_policy?.mode !== "closed") {
    report("warning", "PEER_POLICY_REVIEW", "peer_policy");
  }

  return result(manifest.networks.length);
}
