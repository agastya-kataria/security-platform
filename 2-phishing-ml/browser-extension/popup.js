(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const key = `verdict_${tab.id}`;
  const stored = await chrome.storage.session.get(key);
  const verdict = stored[key];

  const verdictEl = document.getElementById("verdict");
  const detailEl = document.getElementById("detail");

  if (!verdict || verdict.error) {
    verdictEl.textContent = verdict?.error || "No verdict yet";
    verdictEl.className = "verdict unknown";
    return;
  }

  if (verdict.prediction === "phishing") {
    verdictEl.textContent = "⚠ Likely phishing";
    verdictEl.className = "verdict phishing";
  } else {
    verdictEl.textContent = "✓ Looks legitimate";
    verdictEl.className = "verdict legitimate";
  }
  detailEl.textContent = `Confidence: ${Math.round(verdict.phishing_probability * 100)}%`;
})();
