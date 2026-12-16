import { getPartnerSession } from "./partner-client.js";
import { deployment } from "./deployment-settings.mjs";

const transportDescriptions = Object.freeze({
  development: "Local HTTP development transport.",
  "tls-lab": "Local HTTPS laboratory transport.",
  "shared-tls-lab": "Native shared HTTPS laboratory transport.",
  production: "Configured production HTTPS transport."
});

const transportDescription =
  transportDescriptions[deployment.mode] ??
  "Transport configuration unavailable.";

const panel = document.createElement("section");

panel.id = "partner-communication";
panel.className = "graph-panel threat-lab";

panel.innerHTML = `
  <h2>Partner communication</h2>
  <p>Execute protected read-only actions against ServiceDesk.</p>
  <p>Fictional data. ${transportDescription}</p>

  <div class="lab-actions">
    <button id="partner-list">Retrieve services</button>
  </div>

  <label for="partner-service">Select service</label>

  <select id="partner-service">
    <option value="identity">Identity service</option>
    <option value="payment">Payment service</option>
    <option value="notification">Notification service</option>
  </select>

  <div class="lab-actions">
    <button id="partner-status">Retrieve status</button>
    <button id="partner-privacy">Test privacy enforcement</button>
    <button id="partner-deny">Test unauthorized action</button>
    <button id="partner-audit">Verify communication evidence</button>
  </div>

  <p id="partner-state" role="status">Ready</p>
  <pre id="partner-output">No requests submitted.</pre>
`;

const anchor =
  document.querySelector("#threat-lab") ??
  document.querySelector("#tools");

anchor.after(panel);

const state = panel.querySelector("#partner-state");
const output = panel.querySelector("#partner-output");
const buttons = [...panel.querySelectorAll("button")];

try {
  const session = getPartnerSession();

  async function execute(operation) {
    buttons.forEach(button => button.disabled = true);
    state.textContent = "Processing request...";

    try {
      const result = await operation();

      state.textContent =
        result.status ??
        result.report?.reason ??
        "Completed";

      output.textContent =
        JSON.stringify(result, null, 2);

    } catch {
      state.textContent = "Request failed";
      output.textContent = "Partner result unavailable.";
    } finally {
      buttons.forEach(button => button.disabled = false);
    }
  }

  panel.querySelector("#partner-list").onclick =
    () => execute(() => session.listServices());

  panel.querySelector("#partner-status").onclick =
    () => execute(() => session.getServiceStatus(
      panel.querySelector("#partner-service").value
    ));

  panel.querySelector("#partner-privacy").onclick =
    () => execute(() => session.testPrivacy());

  panel.querySelector("#partner-deny").onclick =
    () => execute(() => session.testUnauthorizedAction());

  panel.querySelector("#partner-audit").onclick =
    () => execute(() => session.verifyEvidence());

} catch {
  state.textContent = "Partner communication not configured.";
  buttons.forEach(button => button.disabled = true);
}
