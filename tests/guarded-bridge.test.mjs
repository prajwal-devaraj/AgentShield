import test from "node:test";
import assert from "node:assert/strict";

import {
  createGuardedBridge
} from "../src/runtime/guarded-bridge.mjs";

import {
  verifyAuditLedger
} from "../src/security/audit-ledger.mjs";

const endpoint =
  "https://partner.example/bridge/action-bridge.html";

function setup(options = {}) {
  const calls = {
    created: 0,
    connected: 0,
    catalog: 0,
    executed: 0,
    disposed: 0,
    requests: []
  };

  const bridge = createGuardedBridge({
    bridgeUrl: endpoint,
    sessionId: "test-session",
    callerId: "test-agent",

    createClient(url) {
      calls.created++;
      assert.equal(url, options.bridgeUrl ?? endpoint);

      return {
        async connect() {
          calls.connected++;

          if (options.failConnect) {
            throw new Error("Connection failed");
          }
        },

        async request(type, data) {
          if (type === "catalog") {
            calls.catalog++;

            return options.catalog ?? [{
              name: "get_capabilities",
              effect: "read",
              availability: "bridge"
            }];
          }

          assert.equal(type, "execute");

          calls.executed++;
          calls.requests.push(data);

          if (options.failExecute) {
            throw new Error("Execution failed");
          }

          return {
            product: "AgentShield"
          };
        },

        dispose() {
          calls.disposed++;
        }
      };
    },

    ...options
  });

  function request(overrides = {}) {
    return {
      destination: bridge.policyDestination,
      action: "get_capabilities",
      payload: "{}",
      ...overrides
    };
  }

  return { bridge, calls, request };
}

test("authorized read reaches remote transport", async () => {
  const { bridge, calls, request } = setup();

  const result = await bridge.dispatch(request());

  assert.equal(result.status, "EXECUTED");
  assert.equal(result.result.product, "AgentShield");
  assert.equal(result.remoteDispatches, 1);
  assert.equal(result.auditRecorded, true);

  assert.equal(calls.created, 1);
  assert.equal(calls.connected, 1);
  assert.equal(calls.executed, 1);
  assert.equal(calls.disposed, 1);

  assert.equal(calls.requests[0].name, "get_capabilities");
  assert.deepEqual(calls.requests[0].args, {});
  assert.equal(typeof calls.requests[0].requestId, "string");
});

const blocked = [
  [
    "untrusted destination",
    { destination: "https://unknown.example/actions" },
    "ORIGIN_NOT_ALLOWED"
  ],
  [
    "unauthorized action",
    { action: "delete_record" },
    "ACTION_NOT_ALLOWED"
  ],
  [
    "unapproved destination path",
    { destination: "https://partner.example/other" },
    "DESTINATION_NOT_ALLOWED"
  ],
  [
    "sensitive payload",
    { payload: '{"email":"demo@example.com"}' },
    "SENSITIVE_DATA_BLOCKED"
  ],
  [
    "invalid JSON",
    { payload: "{" },
    "INVALID_REQUEST"
  ]
];

for (const [name, overrides, reason] of blocked) {
  test(`blocks ${name} before transport`, async () => {
    const { bridge, calls, request } = setup();

    const result = await bridge.dispatch(
      request(overrides)
    );

    assert.equal(result.status, "DENY");
    assert.equal(result.reason, reason);
    assert.equal(result.remoteDispatches, 0);
    assert.equal(result.auditRecorded, true);

    assert.equal(calls.created, 0);
    assert.equal(calls.connected, 0);
    assert.equal(calls.executed, 0);
  });
}

const catalogs = [
  ["missing action", []],
  ["remote write action", [{
    name: "get_capabilities",
    effect: "write",
    availability: "bridge"
  }]],
  ["local-only action", [{
    name: "get_capabilities",
    effect: "read",
    availability: "local-only"
  }]]
];

for (const [name, catalog] of catalogs) {
  test(`refuses ${name}`, async () => {
    const { bridge, calls, request } = setup({ catalog });

    const result = await bridge.dispatch(request());

    assert.equal(result.status, "FAILED");
    assert.equal(result.remoteDispatches, 0);
    assert.equal(calls.executed, 0);
    assert.equal(calls.disposed, 1);
  });
}

test("connection failure does not dispatch", async () => {
  const { bridge, calls, request } = setup({
    failConnect: true
  });

  const result = await bridge.dispatch(request());

  assert.equal(result.status, "FAILED");
  assert.equal(result.remoteDispatches, 0);
  assert.equal(calls.executed, 0);
  assert.equal(calls.disposed, 1);
});

test("failed remote execution is not retried", async () => {
  const { bridge, calls, request } = setup({
    failExecute: true
  });

  const result = await bridge.dispatch(request());

  assert.equal(result.status, "FAILED");
  assert.equal(result.remoteDispatches, 1);
  assert.equal(calls.executed, 1);
  assert.equal(calls.disposed, 1);
});

test("explicit loopback development is supported", async () => {
  const { bridge, request } = setup({
    bridgeUrl:
      "http://127.0.0.1:8093/bridge/action-bridge.html",
    allowLoopback: true
  });

  assert.equal(
    bridge.transportMode,
    "loopback-http-development"
  );

  assert.equal(
    bridge.policyDestination,
    "https://loopback.agentshield.example:8093/bridge/action-bridge.html"
  );

  const result = await bridge.dispatch(request());

  assert.equal(result.status, "EXECUTED");
});

test("unsafe transport configurations are rejected", () => {
  const invalid = [
    ["http://partner.example/bridge/action-bridge.html", true],
    ["http://127.0.0.1:8093/bridge/action-bridge.html", false],
    ["https://user:pass@partner.example/bridge/action-bridge.html", false],
    [endpoint + "?extra=1", false],
    [endpoint + "#fragment", false],
    ["https://partner.example/unapproved", false]
  ];

  for (const [bridgeUrl, allowLoopback] of invalid) {
    assert.throws(() => setup({
      bridgeUrl,
      allowLoopback
    }), /Unsafe bridge configuration/);
  }
});

test("guarded communication produces valid audit evidence", async () => {
  const { bridge, request } = setup();

  await bridge.dispatch(request());

  await bridge.dispatch(request({
    payload: '{"email":"demo@example.com"}'
  }));

  const entries = bridge.audit.snapshot();
  const checkpoint = bridge.audit.checkpoint();

  const report = await verifyAuditLedger(
    entries,
    checkpoint
  );

  assert.equal(report.valid, true);
  assert.equal(checkpoint.count, 4);

  assert.deepEqual(
    entries.map(entry => entry.event),
    [
      "ACTION_REQUESTED",
      "ACTION_EXECUTED",
      "ACTION_REQUESTED",
      "PRIVACY_BLOCKED"
    ]
  );

  assert.equal(
    JSON.stringify(entries).includes("demo@example.com"),
    false
  );
});
