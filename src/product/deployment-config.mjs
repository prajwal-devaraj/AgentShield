const localOrigins = Object.freeze({
  agentShieldOrigin: "http://127.0.0.1:8093",
  serviceDeskOrigin: "http://127.0.0.1:8098"
});

const tlsLabOrigins = Object.freeze({
  agentShieldOrigin: "https://agentshield.test:8443",
  serviceDeskOrigin: "https://servicedesk.test:8444"
});

const sharedTlsLabOrigins = Object.freeze({
  agentShieldOrigin: "https://agentshield.test:8445",
  serviceDeskOrigin: "https://servicedesk.test:8445"
});

function validatePublicOrigin(value) {
  if (typeof value !== "string") {
    throw new TypeError("Deployment origin required");
  }

  let url;

  try {
    url = new URL(value);
  } catch {
    throw new TypeError("Invalid deployment origin");
  }

  const labels = url.hostname.split(".");

  const validHostname =
    labels.length >= 2 &&
    labels.every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
    ) &&
    /^[a-z]/.test(labels.at(-1)) &&
    !["localhost", "local"].includes(labels.at(-1));

  if (
    url.protocol !== "https:" ||
    url.origin !== value ||
    url.username ||
    url.password ||
    url.port ||
    !validHostname
  ) {
    throw new TypeError("Unsafe public deployment origin");
  }

  return url.origin;
}

export function createDeploymentConfig({
  mode = "development",
  agentShieldOrigin,
  serviceDeskOrigin
} = {}) {
  if (mode === "development") {
    agentShieldOrigin ??= localOrigins.agentShieldOrigin;
    serviceDeskOrigin ??= localOrigins.serviceDeskOrigin;

    if (
      agentShieldOrigin !== localOrigins.agentShieldOrigin ||
      serviceDeskOrigin !== localOrigins.serviceDeskOrigin
    ) {
      throw new TypeError("Invalid development origins");
    }
  } else if (mode === "tls-lab") {
    agentShieldOrigin ??= tlsLabOrigins.agentShieldOrigin;
    serviceDeskOrigin ??= tlsLabOrigins.serviceDeskOrigin;

    if (
      agentShieldOrigin !== tlsLabOrigins.agentShieldOrigin ||
      serviceDeskOrigin !== tlsLabOrigins.serviceDeskOrigin
    ) {
      throw new TypeError("Invalid TLS laboratory origins");
    }
  } else if (mode === "shared-tls-lab") {
    agentShieldOrigin ??= sharedTlsLabOrigins.agentShieldOrigin;
    serviceDeskOrigin ??= sharedTlsLabOrigins.serviceDeskOrigin;

    if (
      agentShieldOrigin !== sharedTlsLabOrigins.agentShieldOrigin ||
      serviceDeskOrigin !== sharedTlsLabOrigins.serviceDeskOrigin
    ) {
      throw new TypeError("Invalid shared TLS laboratory origins");
    }
  } else if (mode === "production") {
    agentShieldOrigin = validatePublicOrigin(agentShieldOrigin);
    serviceDeskOrigin = validatePublicOrigin(serviceDeskOrigin);

    if (agentShieldOrigin === serviceDeskOrigin) {
      throw new TypeError("Deployment origins must be distinct");
    }
  } else {
    throw new TypeError("Unknown deployment mode");
  }

  return Object.freeze({
    mode,
    agentShieldOrigin,
    serviceDeskOrigin,
    partnerBridgeUrl:
      serviceDeskOrigin + "/bridge/action-bridge.html",
    allowLoopback: mode === "development"
  });
}

export const developmentConfig = createDeploymentConfig();

export const tlsLabConfig = createDeploymentConfig({
  mode: "tls-lab"
});

export const sharedTlsLabConfig = createDeploymentConfig({
  mode: "shared-tls-lab"
});
