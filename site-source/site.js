export class AssistantMount {
  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;

    try {
      const { boot } = await import("./runtime/index.js");

      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl:
          new URL("runtime/sandbox-worker.js", siteBase).href
      });

      const engine = booted.engine;

      const needsKey =
        !engine.mockLLM &&
        !engine.publisherFundedLLM &&
        (!engine.byokKey || engine.byokKey === "demo");

      status.textContent = needsKey
        ? "Connect your model provider using AI model settings."
        : "Security assistant connected.";

      if (!needsKey) {
        const greeting =
          document.querySelector("#ns-msgs .ns-msg.bot");

        if (greeting) {
          greeting.textContent =
            "Inspect agent manifests, evaluate trust policies, detect sensitive data and verify security evidence.";
        }
      }

      return engine;

    } catch {
      status.textContent =
        "Assistant unavailable. Local security inspections remain available.";

      console.error("AgentShield assistant initialization failed.");

      return null;
    }
  }
}

if (typeof window !== "undefined") {
  const integration = document.getElementById("assistant");
  let started = false;

  async function startWhenOpened() {
    if (!integration.open || started) return;
    started = true;

    document.getElementById("assistant-status").textContent =
      "Initializing optional provider integration...";

    await AssistantMount.start();
  }

  integration.addEventListener("toggle", startWhenOpened);
  await startWhenOpened();
}
