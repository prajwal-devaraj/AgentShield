import { createSecureContext } from "node:tls";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { isIP } from "node:net";

function validateHostname(value) {
  if (
    typeof value !== "string" ||
    value.length > 253 ||
    isIP(value) !== 0 ||
    !value.includes(".") ||
    !value.split(".").every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
    )
  ) {
    throw new TypeError("Invalid TLS hostname");
  }

  return value;
}

function prepareIdentity(hostname, otherHostname, credentials) {
  if (
    credentials === null ||
    typeof credentials !== "object" ||
    !Buffer.isBuffer(credentials.key) ||
    !Buffer.isBuffer(credentials.cert)
  ) {
    throw new TypeError("Invalid TLS credentials");
  }

  const key = Buffer.from(credentials.key);
  const cert = Buffer.from(credentials.cert);

  const certificate = new X509Certificate(cert);
  const privateKey = createPrivateKey(key);

  const validFrom = Date.parse(certificate.validFrom);
  const validTo = Date.parse(certificate.validTo);

  if (
    !Number.isFinite(validFrom) ||
    !Number.isFinite(validTo) ||
    validFrom > Date.now() ||
    validTo <= Date.now() ||
    certificate.ca ||
    !certificate.checkPrivateKey(privateKey) ||
    certificate.checkHost(hostname, {
      subject: "never",
      wildcards: false
    }) !== hostname ||
    certificate.checkHost(otherHostname, {
      subject: "never"
    }) !== undefined
  ) {
    throw new Error("Invalid TLS identity");
  }

  return {
    context: createSecureContext({
      key,
      cert,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.3"
    }),
    publicKey: certificate.publicKey.export({
      type: "spki",
      format: "der"
    })
  };
}

export function createSniRouter({
  agentShieldHostname,
  serviceDeskHostname,
  agentShieldCredentials,
  serviceDeskCredentials
} = {}) {
  const agentHost = validateHostname(agentShieldHostname);
  const partnerHost = validateHostname(serviceDeskHostname);

  if (agentHost === partnerHost) {
    throw new TypeError("Distinct TLS hostnames required");
  }

  const agent = prepareIdentity(
    agentHost,
    partnerHost,
    agentShieldCredentials
  );

  const partner = prepareIdentity(
    partnerHost,
    agentHost,
    serviceDeskCredentials
  );

  if (agent.publicKey.equals(partner.publicKey)) {
    throw new Error("Independent TLS keys required");
  }

  const contexts = new Map([
    [agentHost, agent.context],
    [partnerHost, partner.context]
  ]);

  function SNICallback(servername, callback) {
    const context = contexts.get(servername);

    if (!context) {
      return callback(new Error("Unrecognized TLS identity"));
    }

    return callback(null, context);
  }

  function resolveAuthority(servername, host) {
    if (servername !== host) return null;

    if (host === agentHost) return "agentshield";
    if (host === partnerHost) return "servicedesk";

    return null;
  }

  return Object.freeze({
    SNICallback,
    resolveAuthority
  });
}
