const params = new URLSearchParams(window.location.search);

const originalUrl = params.get("url") || "";
const error = params.get("error") || "";
const verdict = params.get("verdict") || "unknown";
const probabilityText = params.get("probability") || "";
const probability = probabilityText ? Number(probabilityText) : NaN;
const risk = params.get("risk") || "unknown";
const reasonsText = params.get("reasons") || "[]";
const policyAction = (params.get("policy_action") || "assess").toLowerCase();
const policyDomain = params.get("policy_domain") || "";
const policyDescription = params.get("policy_description") || "";

const destination = document.getElementById("destination");
const heading = document.getElementById("heading");
const description = document.getElementById("description");
const reasonsList = document.getElementById("reasons");
const verdictElement = document.getElementById("verdict");
const continueButton = document.getElementById("continueButton");

destination.textContent = originalUrl || "Unknown destination";

function addReason(text) {
  const item = document.createElement("li");
  item.textContent = text;
  reasonsList.appendChild(item);
}

if (error) {
  heading.textContent = "Website could not be verified";

  description.textContent =
    "PhishGuard could not contact its scanning service. " +
    "This destination has not been verified as safe. " +
    "Navigation will remain stopped until the policy can be checked.";

  verdictElement.textContent = "NOT VERIFIED";

  addReason(error);

} else if (policyAction === "block") {
  heading.textContent = "Website blocked by administrator";

  description.textContent =
    "Your organization's administrator has explicitly blocked this domain. " +
    "PhishGuard will not allow navigation to this destination.";

  verdictElement.textContent = "ADMIN BLOCK";

  addReason(
    policyDomain
      ? `Administrator block rule: ${policyDomain}`
      : "An administrator block rule matched this destination."
  );

  if (policyDescription) {
    addReason(`Administrator note: ${policyDescription}`);
  }

} else {
  const normalizedVerdict = verdict.toLowerCase();

  if (normalizedVerdict === "phishing") {
    heading.textContent = "Potential phishing website detected";
  } else {
    heading.textContent = "Potential security risk detected";
  }

  description.textContent =
    "PhishGuard intercepted this navigation because its " +
    "security assessment identified a potential risk. " +
    "This is an automated prediction, not proof of malicious activity.";

  verdictElement.textContent = verdict.toUpperCase();

  try {
    const parsedReasons = JSON.parse(reasonsText);

    if (Array.isArray(parsedReasons) && parsedReasons.length > 0) {
      for (const reason of parsedReasons) {
        const signal =
          typeof reason.signal === "string"
            ? reason.signal
            : "Detection signal";

        const points =
          typeof reason.points === "number"
            ? ` (+${reason.points})`
            : "";

        addReason(signal + points);
      }
    } else {
      addReason("No rule-based detection reasons were provided.");
    }
  } catch {
    addReason("Detection details are unavailable.");
  }
}

document.getElementById("probability").textContent =
  Number.isFinite(probability) && probability >= 0 && probability <= 1
    ? `${(probability * 100).toFixed(2)}%`
    : "N/A";

document.getElementById("risk").textContent =
  risk.toUpperCase();

// An administrator block must not offer a bypass button.
if (policyAction === "block") {
  continueButton.hidden = true;
}

document.getElementById("backButton").addEventListener("click", () => {
  history.back();
});

continueButton.addEventListener("click", async () => {
  continueButton.disabled = true;

  try {
    const response = await chrome.runtime.sendMessage({
      type: "PHISHGUARD_CONTINUE",
      url: originalUrl
    });

    if (!response?.ok) {
      throw new Error(
        response?.error || "Could not continue."
      );
    }
  } catch (error) {
    continueButton.disabled = false;

    description.textContent =
      error instanceof Error
        ? error.message
        : "Could not continue.";
  }
});
