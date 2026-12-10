import {
  inspectManifest
} from "../protocol/manifest-inspector.mjs";

import {
  evaluatePeer
} from "../security/peer-policy.mjs";

import {
  inspectPrivacy
} from "../security/privacy.mjs";

import {
  createBaseline,
  verifyResource
} from "../security/baseline.mjs";

import {
  createAuditLedger,
  verifyAuditLedger
} from "../security/audit-ledger.mjs";

const trustedOrigin = "https://partner.example";
const resource = `${trustedOrigin}/network.json`;

const manifest = JSON.stringify({
  networks: [{
    name: "partner_network",
    front_man: "partner_assistant",
    hocon: "./network.json"
  }],
  allowed_peers: [],
  peer_policy: { mode: "closed" }
});

export const scenarios = Object.freeze({
  inspect_manifest: Object.freeze(["valid", "malformed"]),
  evaluate_peer: Object.freeze(["trusted", "untrusted", "insecure"]),
  inspect_privacy: Object.freeze(["safe", "sensitive"]),
  verify_integrity: Object.freeze(["unchanged", "modified"]),
  verify_audit: Object.freeze(["original", "tampered"])
});

export function inspectManifestText(raw) {
  return inspectManifest(
    raw,
    `${trustedOrigin}/agent-manifest.json`
  );
}

export function inspectPrivacyText(raw) {
  const report = inspectPrivacy(raw);

  return {
    valid: report.valid,
    reason: report.reason,
    sensitive: report.sensitive,
    findings: report.findings
  };
}

export function evaluateDestination(destination) {
  return evaluatePeer(destination, [trustedOrigin]);
}

export function getCapabilities() {
  return {
    product: "AgentShield",
    mode: "local-security-inspection",
    supported: Object.keys(scenarios),
    externalRequests: false,
    policyChanges: false,
    irreversibleActions: false,
    privacyDetection: "heuristic",
    evidence: "synthetic test fixtures"
  };
}

export async function runSecurityCheck(action, scenario) {
  if (
    !Object.hasOwn(scenarios, action) ||
    !scenarios[action].includes(scenario)
  ) {
    return { ok: false, reason: "UNKNOWN_SCENARIO" };
  }

  let report;

  switch (action) {
    case "inspect_manifest":
      report = inspectManifestText(
        scenario === "valid" ? manifest : "{"
      );
      break;

    case "evaluate_peer":
      report = evaluateDestination({
        trusted: `${trustedOrigin}/actions`,
        untrusted: "https://unknown.example/actions",
        insecure: "http://partner.example/actions"
      }[scenario]);
      break;

    case "inspect_privacy":
      report = inspectPrivacyText(JSON.stringify(
        scenario === "safe"
          ? { message: "Ordinary example" }
          : { email: "demo@example.com" }
      ));
      break;

    case "verify_integrity": {
      const encode = value => new TextEncoder().encode(value);
      const baseline = await createBaseline(
        resource,
        encode("original network content")
      );

      report = await verifyResource(
        resource,
        encode(
          scenario === "unchanged"
            ? "original network content"
            : "modified network content"
        ),
        baseline
      );
      break;
    }

    case "verify_audit": {
      const ledger = createAuditLedger();
      await ledger.append("ACTION_REQUESTED");
      await ledger.append("ACTION_EXECUTED");

      const entries = structuredClone(ledger.snapshot());

      if (scenario === "tampered") {
        entries[0].event = "ACTION_BLOCKED";
      }

      report = await verifyAuditLedger(
        entries,
        ledger.checkpoint()
      );
      break;
    }
  }

  return { ok: true, action, scenario, report };
}
