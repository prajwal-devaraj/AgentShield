export function renderExecutionGraph(history, controls) {
  const selector = document.getElementById("graph-selection");
  const graph = document.getElementById("execution-graph");
  const detail = document.getElementById("detail");

  selector.replaceChildren();
  graph.replaceChildren();

  function node(label, value, description, state = "") {
    const card = document.createElement("div");
    card.className = "graph-node " + state;

    const heading = document.createElement("span");
    heading.className = "graph-label";
    heading.textContent = label;

    const title = document.createElement("strong");
    title.textContent = value;

    const subtitle = document.createElement("small");
    subtitle.textContent = description;

    card.append(heading, title, subtitle);
    graph.append(card);
  }

  if (history.length === 0) {
    selector.disabled = true;
    selector.onchange = null;

    node(
      "READY",
      "Awaiting inspection",
      "Run a security check to generate evidence."
    );

    return;
  }

  selector.disabled = false;

  history.forEach((item, index) => {
    const option = document.createElement("option");

    option.value = String(index);
    option.textContent =
      `${index + 1}. ${controls[item.action].title} / ${item.scenario}`;

    selector.append(option);
  });

  function draw(index) {
    const item = history[index];
    if (!item) return;

    graph.replaceChildren();

    node(
      "01 / REQUEST",
      item.scenario,
      "Selected fictional scenario"
    );

    node(
      "02 / SECURITY CONTROL",
      controls[item.action].title,
      "Shared deterministic engine"
    );

    node(
      "03 / DECISION",
      item.decision,
      item.evidence?.report?.reason ||
        "See inspection evidence"
    );

    node(
      "04 / VERIFICATION",
      item.passed ? "Passed" : "Failed",
      item.passed
        ? "Expected outcome matched"
        : "Unexpected outcome or execution error",
      item.passed ? "graph-success" : "graph-failure"
    );

    detail.textContent = item.evidence
      ? JSON.stringify(item.evidence, null, 2)
      : "Inspection failed to execute.";
  }

  selector.value = String(history.length - 1);
  selector.onchange = () => draw(Number(selector.value));

  draw(history.length - 1);
}
