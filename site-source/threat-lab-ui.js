import {
  createThreatLab,
  threatScenarios
} from "./src/product/threat-lab.mjs";

const panel = document.createElement("section");
panel.className = "graph-panel threat-lab";
panel.id = "threat-lab";

panel.innerHTML = `
  <h2>Advanced Threat Laboratory</h2>
  <p>Test gateway enforcement using fictional requests.
  No external systems are contacted.</p>

  <label for="threat-scenario">Threat scenario</label>
  <select id="threat-scenario"></select>

  <button id="threat-run">Run simulation</button>

  <h3>Human approval workflow</h3>
  <p>Simulated operation: update fictional-record
  to reviewed at partner.example/actions.</p>

  <div class="lab-actions">
    <button id="threat-request">Request write</button>
    <button id="threat-approve" disabled>
      Approve simulated write
    </button>
    <button id="threat-replay" disabled>
      Attempt approval replay
    </button>
  </div>

  <h3>Audit evidence</h3>

  <div class="lab-actions">
    <button id="threat-verify">Verify audit chain</button>
    <button id="threat-tamper">Test modified evidence</button>
    <button id="threat-reset">Reset laboratory</button>
  </div>

  <p id="threat-status" role="status">Ready</p>
  <pre id="threat-output">No operation performed.</pre>
`;

document.getElementById("tools")
  .insertAdjacentElement("afterend", panel);

const $ = id => document.getElementById(id);

const labels = {
  trusted_read: "Trusted read request",
  untrusted_origin: "Untrusted destination",
  sensitive_payload: "Sensitive payload",
  unauthorized_action: "Unauthorized action",
  untrusted_instruction: "Untrusted tool instruction",
  destination_mismatch: "Unapproved destination path"
};

for (const scenario of threatScenarios) {
  const option = document.createElement("option");
  option.value = scenario;
  option.textContent = labels[scenario];
  $("threat-scenario").append(option);
}

let lab = createThreatLab();
let writeState = "idle";
let busy = false;
let auditCount = 0;

function refresh() {
  $("threat-run").disabled = busy;
  $("threat-scenario").disabled = busy;
  $("threat-request").disabled =
    busy || writeState !== "idle";
  $("threat-approve").disabled =
    busy || writeState !== "review";
  $("threat-replay").disabled =
    busy || writeState !== "executed";
  $("threat-verify").disabled =
    busy || auditCount === 0;
  $("threat-tamper").disabled =
    busy || auditCount === 0;
  $("threat-reset").disabled = busy;
}

async function execute(operation) {
  if (busy) return;

  busy = true;
  refresh();

  try {
    const result = await operation();

    writeState = result.writeState ?? writeState;

    auditCount = result.auditCount ??
      result.checkpoint?.count ?? auditCount;

    $("threat-status").textContent =
      result.status || result.report?.reason ||
      "Verification complete";

    $("threat-output").textContent =
      JSON.stringify(result, null, 2);

  } catch {
    $("threat-status").textContent =
      "Laboratory operation failed. Reset to start again.";

    $("threat-output").textContent =
      "No successful outcome is being reported.";

    writeState = "closed";
  } finally {
    busy = false;
    refresh();
  }
}

$("threat-run").onclick = () =>
  execute(() => lab.run($("threat-scenario").value));

$("threat-request").onclick = () =>
  execute(() => lab.requestWrite());

$("threat-approve").onclick = () =>
  execute(() => lab.approveWrite());

$("threat-replay").onclick = () =>
  execute(() => lab.replayWrite());

$("threat-verify").onclick = () =>
  execute(() => lab.verifyEvidence());

$("threat-tamper").onclick = () =>
  execute(() => lab.verifyEvidence(true));

$("threat-reset").onclick = () => {
  if (busy) return;

  lab = createThreatLab();
  writeState = "idle";
  auditCount = 0;

  $("threat-status").textContent = "Ready";
  $("threat-output").textContent =
    "No operation performed.";

  refresh();
};

refresh();
