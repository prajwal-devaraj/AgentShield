const status = document.querySelector("#assistant-status");
const siteBase = new URL("./", import.meta.url).href;

try {
  const { boot } = await import("./runtime/index.js");

  const { engine } = await boot("#agent-app", {
    originUrl: siteBase,
    sandboxWorkerUrl:
      new URL("runtime/sandbox-worker.js", siteBase).href
  });

  const needsKey =
    !engine.mockLLM &&
    !engine.publisherFundedLLM &&
    (!engine.byokKey || engine.byokKey === "demo");

  status.textContent = needsKey
    ? "Connect your model provider using AI model settings."
    : "Operations assistant initialized.";

} catch {
  status.textContent =
    "Assistant unavailable. The service directory remains accessible.";

  console.error("ServiceDesk assistant initialization failed.");
}
