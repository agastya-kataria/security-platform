const pending = new Map();

async function checkUrl(url) {
  const response = await fetch('http://localhost:5001/predict/url', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({url}),
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`Scoring service returned ${response.status}`);
  const verdict = await response.json();
  if (!Number.isFinite(verdict.phishing_probability) || verdict.phishing_probability < 0 || verdict.phishing_probability > 1) {
    throw new Error('Invalid response from scoring service');
  }
  return verdict;
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.type !== 'score' || !sender.tab || sender.frameId !== 0) return false;
  let parsed;
  try { parsed = new URL(message.url); } catch { reply({error: 'Unsupported page'}); return false; }
  if (!['http:', 'https:'].includes(parsed.protocol) || message.url !== sender.url) {
    reply({error: 'Unsupported page'}); return false;
  }
  const tabId = sender.tab.id;
  const requestKey = `${sender.documentId}:${message.requestId}`;
  pending.set(tabId, requestKey);
  (async () => {
    const settings = await chrome.storage.local.get({warningThreshold: 0.85});
    const threshold = Math.min(1, Math.max(0.5, Number(settings.warningThreshold) || 0.85));
    let verdict;
    try {
      verdict = {...await checkUrl(message.url), threshold};
    } catch {
      verdict = {url: message.url, error: 'Protection unavailable: local scoring service is offline or not ready.'};
    }
    if (pending.get(tabId) !== requestKey) { reply({stale: true}); return; }
    await chrome.storage.session.set({[`tab_${tabId}`]: verdict});
    const warning = !verdict.error && verdict.phishing_probability >= threshold;
    await chrome.action.setBadgeText({tabId, text: verdict.error ? '?' : warning ? '!' : ''});
    await chrome.action.setBadgeBackgroundColor({tabId, color: verdict.error ? '#64748b' : '#b91c1c'});
    reply(verdict);
  })().catch(() => reply({error: 'Protection unavailable'}));
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  pending.delete(tabId);
  chrome.storage.session.remove(`tab_${tabId}`);
});
