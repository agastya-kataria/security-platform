// Calls the local PhishGuard API whenever the active tab navigates, and
// stores the verdict in extension storage keyed by tab id so the popup
// and content script can read it instantly.

const API_BASE = "http://localhost:5001";

async function checkUrl(url) {
  try {
    const res = await fetch(`${API_BASE}/predict/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    return await res.json();
  } catch (e) {
    return { error: "PhishGuard API unreachable. Is api/app.py running on :5001?" };
  }
}

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return; // top-level frame only
  const verdict = await checkUrl(details.url);
  await chrome.storage.session.set({ [`verdict_${details.tabId}`]: verdict });

  if (verdict.prediction === "phishing" && verdict.phishing_probability >= 0.85) {
    chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#D93025" });
    chrome.scripting.executeScript({
      target: { tabId: details.tabId },
      func: (probability) => {
        if (document.getElementById("__phishguard_banner")) return;
        const banner = document.createElement("div");
        banner.id = "__phishguard_banner";
        banner.textContent =
          `⚠ PhishGuard: this page looks like phishing (${Math.round(probability * 100)}% confidence). Do not enter credentials.`;
        Object.assign(banner.style, {
          position: "fixed", top: "0", left: "0", right: "0", zIndex: 2147483647,
          background: "#D93025", color: "#fff", padding: "10px 16px",
          font: "14px/1.4 -apple-system, sans-serif", textAlign: "center",
        });
        document.documentElement.prepend(banner);
      },
      args: [verdict.phishing_probability],
    });
  } else {
    chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
  }
});
