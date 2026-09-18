(() => {
  let lastUrl;
  let requestId = 0;
  let warningHost;

  function clearWarning() {
    warningHost?.remove();
    warningHost = undefined;
  }

  function renderWarning(verdict) {
    clearWarning();
    warningHost = document.createElement('div');
    warningHost.id = '__phishguard_warning';
    const shadow = warningHost.attachShadow({mode: 'closed'});
    const style = document.createElement('style');
    style.textContent = ':host{all:initial;position:fixed;inset:0 0 auto;z-index:2147483647}section{background:#991b1b;color:white;padding:16px 24px;font:14px/1.5 system-ui;box-shadow:0 2px 8px #0005}strong{display:block;font-size:16px}button{margin-left:16px;background:white;border:0;border-radius:4px;padding:6px 12px;color:#991b1b;cursor:pointer}';
    const panel = document.createElement('section');
    panel.setAttribute('role', 'alert');
    const heading = document.createElement('strong');
    heading.textContent = 'PhishGuard: this URL looks suspicious';
    const description = document.createElement('span');
    description.textContent = `Model risk score: ${Math.round(verdict.phishing_probability * 100)}%. Check the destination before entering information.`;
    const dismiss = document.createElement('button');
    dismiss.textContent = 'Dismiss';
    dismiss.addEventListener('click', clearWarning);
    panel.append(heading, description, dismiss);
    shadow.append(style, panel);
    document.documentElement.append(warningHost);
  }

  async function score() {
    const url = location.href;
    if (url === lastUrl) return;
    lastUrl = url;
    const current = ++requestId;
    clearWarning();
    let verdict;
    try { verdict = await chrome.runtime.sendMessage({type: 'score', url, requestId: current}); }
    catch { return; }
    if (current !== requestId || location.href !== url || !verdict || verdict.error || verdict.stale) return;
    if (verdict.phishing_probability >= verdict.threshold) {
      if (document.documentElement) renderWarning(verdict);
      else document.addEventListener('DOMContentLoaded', () => {
        if (current === requestId && location.href === url) renderWarning(verdict);
      }, {once: true});
    }
  }
  score();
  // Covers history-based navigations without intercepting the page's own JS.
  setInterval(score, 1000);
  addEventListener('pageshow', score);
})();
