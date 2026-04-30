// The Phishery — Content Script
// Freezes page rendering at document_start while parallel API checks run

(function () {
  if (location.href.includes(chrome.runtime.id)) return;
  if (!location.href.startsWith("http://") && !location.href.startsWith("https://")) return;

  const overlay = document.createElement("div");
  overlay.id = "__pgm_overlay__";
  overlay.style.cssText = `
    position:fixed!important;inset:0!important;z-index:2147483647!important;
    background:#06060d!important;display:flex!important;align-items:center!important;
    justify-content:center!important;flex-direction:column!important;gap:20px!important;
  `;

  overlay.innerHTML = `
    <div style="display:flex;flex-direction:column;align-items:center;gap:16px;">
      <div style="display:flex;gap:10px;align-items:center;">
        <div class="pgm-dot" style="--d:0s"></div>
        <div class="pgm-dot" style="--d:0.15s"></div>
        <div class="pgm-dot" style="--d:0.3s"></div>
      </div>
      <div style="font-family:'Courier New',monospace;font-size:12px;color:#6366f1;
                  letter-spacing:0.2em;text-transform:uppercase;">
        Running 3 security checks…
      </div>
      <div style="font-family:'Courier New',monospace;font-size:10px;color:#374151;">
        AbuseIPDB · PhishDestroy · Google Safe Browsing
      </div>
    </div>
    <style>
      .pgm-dot {
        width:8px;height:8px;border-radius:50%;background:#6366f1;
        animation:pgm-bounce 0.6s var(--d) ease-in-out infinite alternate;
      }
      @keyframes pgm-bounce { from{opacity:.2;transform:scale(.7)} to{opacity:1;transform:scale(1)} }
    </style>
  `;

  const freeze = document.createElement("style");
  freeze.id = "__pgm_freeze__";
  freeze.textContent = "html,body{overflow:hidden!important;pointer-events:none!important;}";

  function inject() {
    if (document.documentElement) {
      document.documentElement.appendChild(overlay);
      document.documentElement.appendChild(freeze);
    }
  }

  document.documentElement ? inject() : document.addEventListener("DOMContentLoaded", inject, { once: true });

  function remove() {
    document.getElementById("__pgm_overlay__")?.remove();
    document.getElementById("__pgm_freeze__")?.remove();
  }

  chrome.runtime.sendMessage({ type: "CHECK_URL", url: location.href }, (response) => {
    if (chrome.runtime.lastError || !response) { remove(); return; }
    if (!response.blocked) remove();
    // If blocked, background.js will redirect — overlay stays until that fires
  });
})();
