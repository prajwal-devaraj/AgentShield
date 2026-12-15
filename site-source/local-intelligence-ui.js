import { createClassifier } from
    "./src/intelligence/classifier.mjs";

import { createLocalAssistant } from
    "./src/intelligence/orchestrator.mjs";

import { registerActions } from "./site-actions.js";

import { formatAssistantResponse } from
    "./src/intelligence/response-formatter.mjs";

const panel = document.createElement("section");

panel.id = "local-intelligence";
panel.className = "graph-panel threat-lab";

panel.innerHTML = `
    <div class="intelligence-eyebrow">
        AGENTSHIELD INTELLIGENCE ENGINE
    </div>

    <h2>Local security assistant</h2>

    <p>
        On-device intelligence. No API key required.
        Requests are processed by our locally trained
        intent classification model.
    </p>

    <p id="local-ai-status" role="status">
        Loading local intelligence...
    </p>

    <label for="local-ai-input">Your request</label>

    <textarea id="local-ai-input"
        rows="3" maxlength="2048"
        placeholder="Retrieve all partner services"></textarea>

    <div class="intelligence-controls">
        <button type="button" id="local-ai-analyze" disabled>
            Analyze request
        </button>

        <select id="local-ai-selection" aria-label="Action argument" hidden></select>

        <button type="button" id="local-ai-select" hidden>
            Prepare selected action
        </button>

        <button type="button" id="local-ai-confirm" disabled>
            Confirm read action
        </button>

        <button type="button" id="local-ai-cancel" disabled>
            Cancel
        </button>
    </div>

    <div class="intelligence-response">
        <h3>Assistant response</h3>

        <div id="local-ai-summary" role="status">
            Ready to analyze your security request.
        </div>

        <details id="local-ai-evidence" hidden>
            <summary>View technical evidence</summary>
            <pre id="local-ai-output"></pre>
        </details>
    </div>
`;

const anchor = document.querySelector(".metrics");

if (anchor) {
    anchor.before(panel);
} else {
    document.querySelector("main").append(panel);
}

const get = id => panel.querySelector("#local-ai-" + id);

const input = get("input");
const status = get("status");
const output = get("output");
const summary = get("summary");
const evidence = get("evidence");
const analyze = get("analyze");
const selection = get("selection");
const select = get("select");
const confirm = get("confirm");
const cancel = get("cancel");

let assistant;
let pendingId = null;

function showResponse(result) {
    let message = formatAssistantResponse(result);

    if (result.status === "CONFIRMATION_REQUIRED") {
        message += "\n\nProposed action: " +
            result.plan.action.replaceAll("_", " ");

        message += "\nArguments: " +
            JSON.stringify(result.plan.args);
    }

    summary.textContent = message;
    output.textContent = JSON.stringify(result, null, 2);
    evidence.hidden = false;
    evidence.open = false;
}

function clearResponse(message) {
    summary.textContent = message;
    output.textContent = "";
    evidence.open = false;
    evidence.hidden = true;
}

function resetControls() {
    pendingId = null;
    confirm.disabled = true;
    cancel.disabled = true;
    selection.hidden = true;
    select.hidden = true;
    selection.replaceChildren();
}

function showPrepared(result) {
    resetControls();

    showResponse(result);

    if (result.status === "CONFIRMATION_REQUIRED") {
        pendingId = result.plan.id;
        confirm.disabled = false;
        cancel.disabled = false;
        status.textContent = "Review and confirm the proposed read action.";
    } else if (result.status === "NEEDS_SELECTION") {
        selection.hidden = false;
        select.hidden = false;
        cancel.disabled = false;

        for (const value of result.options) {
            const option = document.createElement("option");
            option.value = value;
            option.textContent = value;
            selection.append(option);
        }

        status.textContent = "Select the required argument.";
    } else {
        status.textContent = result.status === "REFUSED"
            ? "Request refused. No action executed."
            : "No action prepared. Try a clearer request.";
    }
}

async function initialize() {
    const response = await fetch(
        new URL("./src/intelligence/model.json", import.meta.url),
        { cache: "no-store" }
    );

    if (!response.ok) {
        throw new Error("Model unavailable");
    }

    const bytes = await response.arrayBuffer();

    const digest = await crypto.subtle.digest("SHA-256", bytes);

    const hash = Array.from(
        new Uint8Array(digest),
        value => value.toString(16).padStart(2, "0")
    ).join("");

    const expected =
        "dd2f14436b5244fb672b7b52161f034bbb51c4e47f0e5c8d9dd52975ea22d322";

    if (hash !== expected) {
        throw new Error("Model fingerprint mismatch");
    }

    const model = JSON.parse(
        new TextDecoder().decode(bytes)
    );

    assistant = createLocalAssistant({
        classifier: createClassifier(model),
        registerActions
    });

    status.textContent =
        "Local model ready | Fingerprint verified | No API key";

    analyze.disabled = false;
}

function prepare(value) {
    try {
        showPrepared(assistant.prepare(input.value, value));
    } catch {
        assistant.cancel();
        resetControls();
        status.textContent = "Request analysis failed.";
        clearResponse("No action executed.");
    }
}

analyze.addEventListener("click", () => prepare());

select.addEventListener("click", () => {
    prepare(selection.value);
});

input.addEventListener("input", () => {
    assistant?.cancel();
    resetControls();
    clearResponse("Analyze the updated request.");
});

cancel.addEventListener("click", () => {
    assistant.cancel();
    resetControls();
    status.textContent = "Request cancelled.";
    clearResponse("No pending action.");
});

confirm.addEventListener("click", async () => {
    if (pendingId === null) return;

    const id = pendingId;

    resetControls();

    input.disabled = true;
    analyze.disabled = true;

    status.textContent = "Executing confirmed read action...";
    clearResponse("Waiting for the confirmed action result.");

    try {
        const result = await assistant.confirm(id);

        status.textContent =
            result.status === "COMPLETED"
                ? "Read action returned. Review execution evidence."
                : result.status;

        showResponse(result);
    } catch {
        status.textContent = "Execution failed.";
        clearResponse("No verified result available.");
    } finally {
        input.disabled = false;
        analyze.disabled = false;
    }
});

initialize().catch(() => {
    status.textContent =
        "Local intelligence unavailable. Model verification failed.";

    clearResponse("No action can be executed.");
});
