import {
  scenarios,
  runSecurityCheck,
  getCapabilities
} from "./security-console.mjs";

const descriptions = Object.freeze({
  inspect_manifest:
    "Inspect a fictional valid or malformed agent manifest.",
  evaluate_peer:
    "Evaluate a trusted, untrusted or insecure fictional peer.",
  inspect_privacy:
    "Inspect a predefined safe or sensitive fictional payload.",
  verify_integrity:
    "Verify unchanged or modified fictional resource content.",
  verify_audit:
    "Verify original or tampered fictional audit evidence."
});

function validArguments(args, keys) {
  return args !== null &&
    typeof args === "object" &&
    !Array.isArray(args) &&
    Object.keys(args).length === keys.length &&
    keys.every(key => Object.hasOwn(args, key));
}

export function registerActions(actions) {
  for (const [name, options] of Object.entries(scenarios)) {
    actions.register({
      name,
      description: descriptions[name],
      effect: "read",
      availability: "local-only",

      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["scenario"],
        properties: {
          scenario: {
            type: "string",
            enum: [...options]
          }
        }
      },

      async execute(args) {
        if (
          !validArguments(args, ["scenario"]) ||
          !options.includes(args.scenario)
        ) {
          return {
            ok: false,
            reason: "INVALID_SCENARIO"
          };
        }

        return runSecurityCheck(name, args.scenario);
      }
    });
  }

  actions.register({
    name: "get_capabilities",
    description:
      "Read AgentShield capabilities and inspection limitations.",
    effect: "read",
    availability: "local-only",

    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },

    execute(args) {
      if (!validArguments(args, [])) {
        return {
          ok: false,
          reason: "INVALID_ARGUMENTS"
        };
      }

      return getCapabilities();
    }
  });
}
