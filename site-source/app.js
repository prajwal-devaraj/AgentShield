import "./threat-lab-ui.js";
import { renderExecutionGraph } from "./execution-graph.js";
import {
  scenarios,
  runSecurityCheck,
  inspectManifestText,
  inspectPrivacyText,
  evaluateDestination
} from "./src/product/security-console.mjs";

const controls = {
  inspect_manifest: {
    title: "Trust Inspector",
    description: "Inspect agent manifests and identify structural violations."
  },
  evaluate_peer: {
    title: "Policy Engine",
    description: "Evaluate peer origins against an explicit trust policy."
  },
  inspect_privacy: {
    title: "Privacy Guard",
    description: "Identify sensitive fields and common credential patterns."
  },
  verify_integrity: {
    title: "Integrity Monitor",
    description: "Compare resource content against a SHA-256 baseline."
  },
  verify_audit: {
    title: "Audit Ledger",
    description: "Verify hash-linked records and detect modified evidence."
  }
};

const expected = {
  inspect_manifest: { valid: true, malformed: false },
  evaluate_peer: { trusted: true, untrusted: false, insecure: false },
  inspect_privacy: { safe: false, sensitive: true },
  verify_integrity: { unchanged: true, modified: false },
  verify_audit: { original: true, tampered: false }
};

const resultFields = {
  inspect_manifest: "valid",
  evaluate_peer: "allowed",
  inspect_privacy: "sensitive",
  verify_integrity: "verified",
  verify_audit: "valid"
};

const $ = id => document.getElementById(id);
const history = [];
let currentView = "overview";
let busy = false;

function decisionFor(action, report) {
  if (action === "inspect_privacy") {
    if (!report.valid) return "Inspection refused";
    return report.sensitive
      ? "Sensitive data detected"
      : "No patterns detected";
  }

  if (action === "evaluate_peer") {
    return report.allowed ? "Allowed" : "Denied";
  }

  return report[resultFields[action]]
    ? "Valid"
    : "Rejected";
}

function setBusy(value) {
  busy = value;
  document.querySelectorAll("#navigation button, #tools button, #run-all, #inspect-input, #clear-history").forEach(button => {
    button.disabled = value;
  });
}

function renderHistory() {
  renderExecutionGraph(history, controls);
  $("total").textContent = history.length;
  $("passed").textContent =
    history.filter(item => item.passed).length;
  $("failed").textContent =
    history.filter(item => !item.passed).length;

  $("empty-state").hidden = history.length > 0;
  $("history").replaceChildren();

  for (const item of [...history].reverse()) {
    const row = document.createElement("tr");

    const name = document.createElement("td");
    name.textContent = controls[item.action].title;

    const scenario = document.createElement("td");
    scenario.textContent = item.scenario;

    const decision = document.createElement("td");
    decision.textContent = item.decision;

    if (["Denied", "Rejected", "Sensitive data detected"].includes(item.decision)) {
      decision.classList.add("decision-blocked");
    } else if (["Allowed", "Valid", "No patterns detected"].includes(item.decision)) {
      decision.classList.add("decision-allowed");
    } else {
      decision.classList.add("decision-review");
    }

    const result = document.createElement("td");
    result.className = item.passed ? "success" : "failure";
    result.textContent = item.passed ? "PASS" : "FAIL";

    row.append(name, scenario, decision, result);
    $("history").append(row);
  }
}

async function executeCheck(action, scenario) {
  try {
    const result = await runSecurityCheck(action, scenario);
    const report = result.report || {};

    const passed = result.ok === true && (action !== "inspect_privacy" || report.valid === true) &&
      report[resultFields[action]] === expected[action][scenario];

    history.push({
      action,
      scenario,
      passed,
      decision: decisionFor(action, report), evidence: { ...result, expectedOutcomeMatched: passed }
    });

    $("detail").textContent = JSON.stringify({
      ...result,
      expectedOutcomeMatched: passed
    }, null, 2);

  } catch {
    history.push({
      action,
      scenario,
      passed: false,
      decision: "Execution error"
    });

    $("detail").textContent = "Security check failed to execute.";
  }

  renderHistory();
}

async function runOne(action, scenario) {
  if (busy) return;
  setBusy(true);

  try {
    await executeCheck(action, scenario);
  } finally {
    setBusy(false);
  }
}

function renderTools() {
  $("tools").replaceChildren();

  const actions = currentView === "overview"
    ? Object.keys(controls)
    : [currentView];

  for (const action of actions) {
    const config = controls[action];
    const card = document.createElement("article");
    card.className = "tool-card";

    const index = document.createElement("span");
    index.className = "tool-index";
    index.textContent = "SECURITY CONTROL";

    const title = document.createElement("h2");
    title.textContent = config.title;

    const description = document.createElement("p");
    description.textContent = config.description;

    const select = document.createElement("select");
    select.setAttribute("aria-label", config.title + " scenario");

    for (const scenario of scenarios[action]) {
      const option = document.createElement("option");
      option.value = scenario;
      option.textContent = scenario.replaceAll("_", " ");
      select.append(option);
    }

    const button = document.createElement("button");
    button.textContent = "Run inspection";
    button.onclick = () => runOne(action, select.value);

    const actionsRow = document.createElement("div");
    actionsRow.className = "controls";
    actionsRow.append(select, button);

    card.append(index, title, description, actionsRow);
    $("tools").append(card);
  }
}

$("navigation").addEventListener("click", event => {
  const button = event.target.closest("[data-view]");
  if (!button || busy) return;

  const view = button.dataset.view;
  if (view !== "overview" && !Object.hasOwn(controls, view)) return;

  currentView = view;

  $("navigation").querySelectorAll("button").forEach(item => {
    item.classList.toggle("active", item === button);

    if (item === button) {
      item.setAttribute("aria-current", "true");
    } else {
      item.removeAttribute("aria-current");
    }
  });

  $("page-title").textContent = view === "overview"
    ? "Security overview"
    : controls[view].title;

  $("page-description").textContent = view === "overview"
    ? "Inspect agent trust boundaries and verify security evidence."
    : controls[view].description;

  renderTools();
});

$("run-all").onclick = async () => {
  if (busy) return;
  setBusy(true);

  try {
    for (const [action, options] of Object.entries(scenarios)) {
      for (const scenario of options) {
        await executeCheck(action, scenario);
      }
    }
  } finally {
    setBusy(false);
  }
};

$("inspect-input").onclick = () => {
  const raw = $("manual-input").value;
  const type = $("input-type").value;

  try {
    const report = type === "manifest"
      ? inspectManifestText(raw)
      : type === "privacy"
        ? inspectPrivacyText(raw)
        : evaluateDestination(raw);

    $("manual-result").textContent =
      JSON.stringify(report, null, 2);
  } catch {
    $("manual-result").textContent = "Inspection failed.";
  }
};

$("clear-history").onclick = () => {
  history.length = 0;
  $("detail").textContent = "No result selected.";
  renderHistory();
};

renderTools();
renderHistory();

import "./partner-ui.js";
import "./local-intelligence-ui.js";
