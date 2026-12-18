const currentUrl = document.getElementById("currentUrl");
const scanButton = document.getElementById("scanButton");
const message = document.getElementById("message");
const resultSection = document.getElementById("result");

let activeUrl = "";

function setMessage(text, isError = false) {
  message.textContent = text;
  message.className = isError ? "message error" : "message";
}

function percentage(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "N/A";
  }

  return `${(value * 100).toFixed(2)}%`;
}

function displayResult(data) {
  const ml = data.ml || {};
  const prediction = ml.prediction?.toLowerCase() || "unknown";

  const verdict = document.getElementById("verdict");
  verdict.textContent = prediction.toUpperCase();

  verdict.className = "verdict";

  if (prediction === "phishing") {
    verdict.classList.add("danger");
  } else if (prediction !== "legitimate") {
    verdict.classList.add("warning");
  }

  document.getElementById("probability").textContent =
    percentage(ml.phishing_probability);

  document.getElementById("risk").textContent =
    String(data.risk_level || "N/A").toUpperCase();

  document.getElementById("score").textContent =
    typeof data.risk_score === "number"
      ? `${data.risk_score.toFixed(0)} / 100`
      : "N/A";

  document.getElementById("model").textContent =
    `${ml.algorithm || "N/A"} (${ml.model_version || "N/A"})`;

  const reasonsList = document.getElementById("reasons");
  reasonsList.replaceChildren();

  for (const reason of data.reasons || []) {
    const item = document.createElement("li");
    item.textContent =
      `${reason.signal || "Detection signal"} (+${reason.points ?? 0})`;

    reasonsList.appendChild(item);
  }

  if (ml.status !== "available") {
    const item = document.createElement("li");
    item.textContent = "ML prediction is unavailable.";
    reasonsList.appendChild(item);
  }

  resultSection.classList.remove("hidden");
}

async function loadActiveTab() {
  try {
    const [tab] = await chrome.tabs.query({
      active: true,
      currentWindow: true
    });

    activeUrl = tab?.url || "";

    if (!/^https?:\/\//i.test(activeUrl)) {
      currentUrl.textContent =
        "This page cannot be scanned by PhishGuard.";

      scanButton.disabled = true;
      setMessage("Open an HTTP or HTTPS website to scan.");
      return;
    }

    currentUrl.textContent = activeUrl;
    scanButton.disabled = false;
    setMessage("Ready to scan the current website.");
  } catch {
    currentUrl.textContent = "Could not read the current tab.";
    setMessage("Unable to access the active browser tab.", true);
  }
}

scanButton.addEventListener("click", async () => {
  if (!activeUrl) return;

  scanButton.disabled = true;
  resultSection.classList.add("hidden");
  setMessage("Analyzing URL using PhishGuard ML...");

  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHGUARD_SCAN_ACTIVE_TAB",
      url: activeUrl
    });

    if (!response?.ok) {
      throw new Error(response?.error || "Scan failed.");
    }

    displayResult(response.result);
    setMessage("Scan completed successfully.");
  } catch (error) {
    setMessage(
      error instanceof Error ? error.message : "Unable to scan URL.",
      true
    );
  } finally {
    scanButton.disabled = false;
  }
});

loadActiveTab();
