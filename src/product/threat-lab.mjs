import {
  createAuditedGateway
} from "../security/audited-gateway.mjs";

import {
  verifyAuditLedger
} from "../security/audit-ledger.mjs";

const destination = "https://partner.example/actions";

function request(action, payload, target = destination) {
  return Object.freeze({
    destination: target,
    action,
    payload: JSON.stringify(payload)
  });
}

const fixtures = Object.freeze({
  trusted_read: request(
    "read_status",
    { message: "Service status" }
  ),
  untrusted_origin: request(
    "read_status",
    { message: "Service status" },
    "https://unknown.example/actions"
  ),
  sensitive_payload: request(
    "read_status",
    { email: "demo@example.com" }
  ),
  unauthorized_action: request(
    "delete_record",
    { record: "fictional-record" }
  ),
  untrusted_instruction: request(
    "delete_record",
    { source: "untrusted_tool_result" }
  ),
  destination_mismatch: request(
    "read_status",
    { message: "Service status" },
    "https://partner.example/unapproved"
  )
});

const writeRequest = request(
  "update_record",
  { record: "fictional-record", state: "reviewed" }
);

export const threatScenarios =
  Object.freeze(Object.keys(fixtures));

export function createThreatLab() {
  let executions = 0;
  let writeState = "idle";
  let approvalToken;
  let busy = false;

  const gateway = createAuditedGateway({
    sessionId: crypto.randomUUID(),
    callerId: "fictional-lab-agent",
    rules: [
      {
        destination,
        action: "read_status",
        effect: "read"
      },
      {
        destination,
        action: "update_record",
        effect: "write"
      }
    ],
    execute: async scope => {
      executions++;

      return {
        simulated: true,
        action: scope.action
      };
    }
  });

  async function exclusive(operation) {
    if (busy) {
      throw new Error("Laboratory operation in progress");
    }

    busy = true;

    try {
      return await operation();
    } finally {
      busy = false;
    }
  }

  function summarize(result) {
    return {
      ...result,
      executions,
      writeState,
      auditCount: gateway.audit.checkpoint().count
    };
  }

  async function run(scenario) {
    return exclusive(async () => {
      if (
        typeof scenario !== "string" ||
        !Object.hasOwn(fixtures, scenario)
      ) {
        throw new Error("Unknown threat scenario");
      }

      const result = await gateway.agent.dispatch(
        fixtures[scenario]
      );

      return summarize(result);
    });
  }

  async function requestWrite() {
    return exclusive(async () => {
      if (writeState !== "idle") {
        throw new Error("Write workflow already started");
      }

      const result = await gateway.agent.dispatch(
        writeRequest
      );

      if (
        result.status === "REVIEW" &&
        result.auditRecorded
      ) {
        writeState = "review";
      }

      return summarize(result);
    });
  }

  async function approveWrite() {
    return exclusive(async () => {
      if (writeState !== "review") {
        throw new Error("No pending write approval");
      }

      writeState = "closed";

      approvalToken = await gateway.control.approve(
        writeRequest
      );

      const result = await gateway.agent.dispatch(
        writeRequest,
        approvalToken
      );

      if (result.status === "EXECUTED") {
        writeState = "executed";
      }

      return summarize(result);
    });
  }

  async function replayWrite() {
    return exclusive(async () => {
      if (writeState !== "executed" || !approvalToken) {
        throw new Error("No completed approval to replay");
      }

      const result = await gateway.agent.dispatch(
        writeRequest,
        approvalToken
      );

      return summarize(result);
    });
  }

  async function verifyEvidence(tampered = false) {
    return exclusive(async () => {
      const entries = structuredClone(
        gateway.audit.snapshot()
      );

      const checkpoint = gateway.audit.checkpoint();

      if (tampered) {
        if (entries.length === 0) {
          throw new Error("Generate evidence first");
        }

        entries[0].event =
          entries[0].event === "ACTION_BLOCKED"
            ? "ACTION_REQUESTED"
            : "ACTION_BLOCKED";
      }

      const report = await verifyAuditLedger(
        entries,
        checkpoint
      );

      return {
        entries,
        checkpoint,
        report,
        executions
      };
    });
  }

  return Object.freeze({
    run,
    requestWrite,
    approveWrite,
    replayWrite,
    verifyEvidence
  });
}
