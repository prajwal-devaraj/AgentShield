import {
  validatePartnerArguments,
  validatePartnerResponse
} from "./partner-contract.mjs";

import {
  createGuardedBridge
} from "../runtime/guarded-bridge.mjs";

import {
  verifyAuditLedger
} from "../security/audit-ledger.mjs";

import {
  createDeploymentConfig,
  developmentConfig
} from "./deployment-config.mjs";

export function createPartnerSession({
  callerOrigin,
  createClient,
  deployment = developmentConfig
}) {
  const config = createDeploymentConfig(deployment);

  if (typeof createClient !== "function") {
    throw new TypeError("Partner client factory required");
  }

  if (callerOrigin !== config.agentShieldOrigin) {
    throw new Error("Partner origin not configured");
  }

  let clientCreations = 0;
  let inFlight = false;

  const bridge = createGuardedBridge({
    bridgeUrl: config.partnerBridgeUrl,

    sessionId: crypto.randomUUID(),
    callerId: "agentshield-workspace",
    allowLoopback: config.allowLoopback,
    validateArguments: validatePartnerArguments,
    validateResponse: validatePartnerResponse,

    allowedActions: [
      "list_services",
      "get_service_status"
    ],

    createClient(url) {
      clientCreations++;
      return createClient(url);
    }
  });

  async function dispatch(action, args) {
    if (inFlight) {
      return {
        status: "BUSY",
        reason: "PARTNER_SESSION_BUSY",
        auditRecorded: false,
        clientCreations
      };
    }

    inFlight = true;

    try {
      const result = await bridge.dispatch({
        destination: bridge.policyDestination,
        action,
        payload: JSON.stringify(args)
      });

      return {
        ...result,
        clientCreations
      };
    } finally {
      inFlight = false;
    }
  }

  async function listServices() {
    return dispatch("list_services", {});
  }

  async function getServiceStatus(service) {
    if (!["identity", "payment", "notification"].includes(service)) {
      throw new TypeError("Unknown service");
    }

    return dispatch("get_service_status", { service });
  }

  async function testPrivacy() {
    return dispatch("get_service_status", {
      service: "payment",
      email: "demo@example.com"
    });
  }

  async function testUnauthorizedAction() {
    return dispatch("update_service_status", {
      service: "payment"
    });
  }

  async function verifyEvidence() {
    const entries = bridge.audit.snapshot();
    const checkpoint = bridge.audit.checkpoint();
    const snapshotClientCreations = clientCreations;
    const snapshotInFlight = inFlight;

    return {
      entries,
      checkpoint,
      report: await verifyAuditLedger(entries, checkpoint),
      clientCreations: snapshotClientCreations,
      inFlight: snapshotInFlight
    };
  }

  return Object.freeze({
    listServices,
    getServiceStatus,
    testPrivacy,
    testUnauthorizedAction,
    verifyEvidence
  });
}
