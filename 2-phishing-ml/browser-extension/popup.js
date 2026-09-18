(async () => {
  const settings = await chrome.storage.local.get({warningThreshold: 0.85});
  document.getElementById('threshold').value = settings.warningThreshold;
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  const verdict = tab ? (await chrome.storage.session.get(`tab_${tab.id}`))[`tab_${tab.id}`] : null;
  const title = document.getElementById('verdict');
  if (!verdict || verdict.error) title.textContent = verdict?.error || 'No score available for this page.';
  else {
    title.textContent = verdict.phishing_probability >= verdict.threshold ? 'Suspicious URL' : 'Below warning threshold';
    document.getElementById('detail').textContent = `Model risk score: ${Math.round(verdict.phishing_probability * 100)}%`;
  }
  document.getElementById('settings').addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = Number(document.getElementById('threshold').value);
    if (Number.isFinite(value) && value >= 0.5 && value <= 1) {
      await chrome.storage.local.set({warningThreshold: value});
      document.getElementById('saved').textContent = 'Saved. Applies on the next navigation.';
    }
  });
})();
