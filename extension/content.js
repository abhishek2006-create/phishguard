const pendingLinks = new WeakSet();

document.addEventListener(
  "click",
  event => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }

    const target = event.target;

    if (!(target instanceof Element)) {
      return;
    }

    const anchor = target.closest("a[href]");

    if (
      !anchor ||
      anchor.hasAttribute("download") ||
      (anchor.target && anchor.target.toLowerCase() !== "_self")
    ) {
      return;
    }

    let destination;

    try {
      destination = new URL(anchor.href);
    } catch {
      return;
    }

    if (!["http:", "https:"].includes(destination.protocol)) {
      return;
    }

    if (
  ["localhost", "127.0.0.1", "::1"].includes(destination.hostname)
) {
  return;
}
    // Ignore same-page navigation, including dashboard section links.
    if (
      destination.origin === window.location.origin &&
      destination.pathname === window.location.pathname &&
      destination.search === window.location.search
    ) {
      return;
    }

    // Do not intercept navigation inside the local PhishGuard dashboard.
    const isLocalDashboard =
      ["localhost", "127.0.0.1"].includes(window.location.hostname) &&
      window.location.port === "5173";

    if (
      isLocalDashboard &&
      destination.origin === window.location.origin
    ) {
      return;
    }

    if (pendingLinks.has(anchor)) {
      event.preventDefault();
      return;
    }

    pendingLinks.add(anchor);

    event.preventDefault();
    event.stopImmediatePropagation();

    chrome.runtime.sendMessage(
      {
        type: "PHISHGUARD_SCAN_LINK",
        url: destination.href
      },
      response => {
        if (chrome.runtime.lastError) {
          const proceed = window.confirm(
            "PhishGuard could not verify this link. " +
            "Do you still want to visit it?"
          );

          if (proceed) {
            window.location.assign(destination.href);
          }

          return;
        }

        if (!response?.ok) {
          console.error(
            "PhishGuard link scan failed:",
            response?.error
          );
        }
      }
    );
  },
  true
);
