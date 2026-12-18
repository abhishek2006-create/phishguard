
const API_URL = "http://127.0.0.1:8000/api/check-url";

// Prevent duplicate automatic scans after an existing manual scan.
const approvedNavigations = new Set();

async function scanUrl(url) {
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  });

  if (!response.ok) {
    let message = `API request failed (${response.status}).`;

    try {
      const data = await response.json();
      if (typeof data.detail === "string") message = data.detail;
    } catch {
      // Keep default error.
    }

    throw new Error(message);
  }

  return response.json();
}

function isWebUrl(value) {
  try {
    const parsed = new URL(value);
    return ["http:", "https:"].includes(parsed.protocol);
  } catch {
    return false;
  }
}

function isLocalUrl(value) {
  try {
    const hostname = new URL(value).hostname;
    return ["localhost", "127.0.0.1", "::1"].includes(hostname);
  } catch {
    return false;
  }
}

function shouldWarn(result) {
  const action = result?.policy_action?.toLowerCase();

  if (action === "allow") return false;
  if (action === "block") return true;

  return (
    result?.ml?.prediction?.toLowerCase() === "phishing" ||
    result?.risk_level?.toLowerCase() === "high" ||
    result?.is_suspicious === true
  );
}

function setStatus(tabId, status) {
  const states = {
    checking: { text: "...", color: "#D97706", title: "PhishGuard: Checking website" },
    safe: { text: "SAFE", color: "#16A34A", title: "PhishGuard: No warning detected" },
    risk: { text: "RISK", color: "#DC2626", title: "PhishGuard: Suspicious website" },
    error: { text: "ERR", color: "#6B7280", title: "PhishGuard: Verification unavailable" }
  };

  const state = states[status] || states.error;

  chrome.action.setBadgeText({ tabId, text: state.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: state.color });
  chrome.action.setTitle({ tabId, title: state.title });
}

function createWarningUrl(url, result, error = "") {
  const warningUrl = new URL(chrome.runtime.getURL("warning.html"));

  warningUrl.searchParams.set("url", url);

  if (result) {
    warningUrl.searchParams.set("verdict", result.ml?.prediction || "unknown");
    warningUrl.searchParams.set(
      "probability",
      String(result.ml?.phishing_probability ?? "")
    );
    warningUrl.searchParams.set("risk", String(result.risk_level || "unknown"));
    warningUrl.searchParams.set("reasons", JSON.stringify(result.reasons || []));
    warningUrl.searchParams.set("policy_action", result.policy_action || "assess");

    if (result.domain_override) {
      warningUrl.searchParams.set("policy_domain", result.domain_override.domain || "");
      warningUrl.searchParams.set(
        "policy_description",
        result.domain_override.description || ""
      );
    }
  }

  if (error) warningUrl.searchParams.set("error", error);

  return warningUrl.toString();
}

// AUTOMATIC WEBSITE SCANNING
chrome.webNavigation.onCommitted.addListener(details => {
  if (details.frameId !== 0 || !isWebUrl(details.url)) return;
  if (isLocalUrl(details.url)) return;

  const key = `${details.tabId}|${details.url}`;

  if (approvedNavigations.has(key)) {
    approvedNavigations.delete(key);
    return;
  }

  // Never scan PhishGuard's own warning or extension pages.
  if (details.url.startsWith(chrome.runtime.getURL(""))) return;

  automaticallyScanTab(details.tabId, details.url);
});

async function automaticallyScanTab(tabId, url) {
  setStatus(tabId, "checking");

  try {
    const result = await scanUrl(url);

    // Do not act on a result if the user has navigated elsewhere.
    const tab = await chrome.tabs.get(tabId);
    if (!tab || tab.url !== url) return;

    if (shouldWarn(result)) {
      setStatus(tabId, "risk");

      await chrome.tabs.update(tabId, {
        url: createWarningUrl(url, result)
      });
    } else {
      setStatus(tabId, "safe");
    }
  } catch (error) {
    console.error("PhishGuard automatic scan failed:", error);
    setStatus(tabId, "error");
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "PHISHGUARD_SCAN_ACTIVE_TAB") {
    if (!isWebUrl(message.url)) {
      sendResponse({ ok: false, error: "Invalid web URL." });
      return;
    }

    scanUrl(message.url)
      .then(result => sendResponse({ ok: true, result }))
      .catch(error => sendResponse({
        ok: false,
        error: error.message || "Unable to scan URL."
      }));

    return true;
  }

  if (message?.type === "PHISHGUARD_SCAN_LINK") {
    const tabId = sender.tab?.id;
    const url = message.url;

    if (tabId === undefined || !isWebUrl(url)) {
      sendResponse({ ok: false, error: "Invalid destination URL." });
      return;
    }

    scanUrl(url)
      .then(async result => {
        if (shouldWarn(result)) {
          setStatus(tabId, "risk");
          await chrome.tabs.update(tabId, {
            url: createWarningUrl(url, result)
          });

          sendResponse({ ok: true, action: "warning", result });
        } else {
          approvedNavigations.add(`${tabId}|${url}`);
          setStatus(tabId, "safe");

          await chrome.tabs.update(tabId, { url });

          sendResponse({ ok: true, action: "continue", result });
        }
      })
      .catch(async error => {
        try {
          await chrome.tabs.update(tabId, {
            url: createWarningUrl(url, null, error.message)
          });

          sendResponse({
            ok: false,
            action: "verification_warning",
            error: error.message
          });
        } catch {
          sendResponse({
            ok: false,
            error: "Could not display the verification warning."
          });
        }
      });

    return true;
  }

  if (message?.type === "PHISHGUARD_CONTINUE") {
    const tabId = sender.tab?.id;
    const url = message.url;

    if (tabId === undefined || !isWebUrl(url)) {
      sendResponse({ ok: false, error: "Invalid destination URL." });
      return;
    }

    scanUrl(url)
      .then(async result => {
        if (result?.policy_action?.toLowerCase() === "block") {
          sendResponse({
            ok: false,
            blocked: true,
            error: "This destination is blocked by your administrator."
          });
          return;
        }

        approvedNavigations.add(`${tabId}|${url}`);
        setStatus(tabId, "safe");

        await chrome.tabs.update(tabId, { url });
        sendResponse({ ok: true });
      })
      .catch(error => {
        sendResponse({
          ok: false,
          error: error.message ||
            "Could not verify the administrator policy. Navigation was stopped."
        });
      });

    return true;
  }
});
