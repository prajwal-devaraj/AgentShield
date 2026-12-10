import {
  inspectPrivacy
} from "../src/security/privacy.mjs";

import {
  createAuditLedger
} from "../src/security/audit-ledger.mjs";

export function registerActions(actions) {
  const ledger = createAuditLedger();
  let executions = 0;

  const callerOrigins = [
    "http://127.0.0.1:8090"
  ];

  actions.register({
    name: "inspect_message",
    description: "Inspect a fictional message",
    effect: "read",
    availability: "bridge",
    callerOrigins,
    inputSchema: {
      type: "object",
      properties: {
        message: {
          type: "string",
          maxLength: 120
        }
      },
      required: ["message"],
      additionalProperties: false
    },
    execute: async args => {
      await ledger.append("ACTION_REQUESTED");

      const privacy = inspectPrivacy(
        JSON.stringify(args)
      );

      if (!privacy.valid || privacy.sensitive) {
        await ledger.append("PRIVACY_BLOCKED");
        throw new Error("AGENTSHIELD_PRIVACY_BLOCKED");
      }

      executions++;

      await ledger.append("ACTION_EXECUTED");

      return {
        accepted: true,
        executions
      };
    }
  });

  actions.register({
    name: "get_evidence",
    description: "Retrieve session audit evidence",
    effect: "read",
    availability: "bridge",
    callerOrigins,
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },
    execute: async () => ({
      executions,
      entries: ledger.snapshot(),
      checkpoint: ledger.checkpoint()
    })
  });
}
