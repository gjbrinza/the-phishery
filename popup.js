// The Phishery — Popup Script

function threshColor(v) {
  if (v <= 30) return "#e84a6b"; // sensitive — red
  if (v <= 55) return "#4aace8"; // balanced — blue
  if (v <= 75) return "#f5a623"; // conservative — amber
  return "#34d399";              // strict — green
}

function threshDesc(v) {
  if (v <= 30) return "High sensitivity \u2014 catches more, may over-block";
  if (v <= 55) return "Balanced \u2014 recommended default";
  if (v <= 75) return "Conservative \u2014 only high-confidence threats";
  return "Strict \u2014 sources must strongly agree to block";
}

function updateThreshDisplay(v) {
  v = parseInt(v, 10);
  document.getElementById("thresh-val").textContent = v + "%";
  document.getElementById("thresh-val").style.color = threshColor(v);
  document.getElementById("thresh-desc").textContent = threshDesc(v);
  document.getElementById("thresh-slider").value = v;
}

function updateStatusStrip(useAbuseIPDB, usePhishDestroy, useGoogleSB, useML, hasAbuseKey, hasGoogleKey) {
  var count = 0;
  if (usePhishDestroy) count++;
  if (useML) count++;
  if (useAbuseIPDB && hasAbuseKey) count++;
  if (useGoogleSB && hasGoogleKey) count++;

  var dot  = document.getElementById("sdot");
  var main = document.getElementById("s-main");
  var sub  = document.getElementById("s-sub");

  if (count === 0) {
    dot.className = "sdot amber";
    main.textContent = "No sources active";
    sub.textContent  = "Add API keys";
  } else if (count < 4) {
    dot.className = "sdot amber";
    main.textContent = count + "/4 sources active";
    sub.textContent  = "Partial protection";
  } else {
    dot.className = "sdot green";
    main.textContent = "Fully protected";
    sub.textContent  = "All 4 sources active";
  }
}

function refreshStatus() {
  chrome.storage.local.get(null, function(all) {
    updateStatusStrip(
      all.useAbuseIPDB !== false,
      all.usePhishDestroy !== false,
      all.useGoogleSB !== false,
      all.useML !== false,
      !!(all.abuseipdb_api_key),
      !!(all.google_api_key)
    );
  });
}

function showMsg(elId, text, color) {
  var el = document.getElementById(elId);
  el.textContent = text;
  el.style.color = color;
  setTimeout(function() { el.textContent = ""; }, 2500);
}

var SHORT_NAMES = {
  "Google Safe Browsing": "Google SB",
  "AbuseIPDB":            "AbuseIPDB",
  "PhishDestroy":         "PhishDestroy",
  "PUCNN ML":             "PUCNN ML"
};

function riskColor(pct) {
  return pct >= 60 ? "var(--red)" : pct >= 30 ? "var(--yellow)" : "var(--green)";
}

function renderRisk(result) {
  var pct    = Math.round((result.riskScore    || 0)   * 100);
  var thresh = Math.round((result.scoreThreshold || 0.4) * 100);
  var color  = riskColor(pct);
  var label  = pct >= 60 ? "High risk" : pct >= 30 ? "Suspicious" : "Safe";

  document.getElementById("risk-pct").textContent   = pct + "%";
  document.getElementById("risk-pct").style.color   = color;
  document.getElementById("risk-status").textContent = label;
  document.getElementById("risk-status").style.color = color;
  document.getElementById("risk-fill").style.width      = Math.min(pct, 100) + "%";
  document.getElementById("risk-fill").style.background = color;
  document.getElementById("risk-marker").style.left     = thresh + "%";

  var srcRows = document.getElementById("src-rows");
  srcRows.innerHTML = "";
  (result.sources || []).forEach(function(src) {
    var confText, confColor;
    if (!src.enabled || src.reason === "Disabled") {
      confText = "OFF"; confColor = "var(--muted)";
    } else if (src.confidence === null || src.confidence === undefined) {
      confText = "—"; confColor = "var(--muted)";
    } else {
      var c = Math.round(src.confidence * 100);
      confText  = c + "%";
      confColor = riskColor(c);
    }
    var row = document.createElement("div");
    row.className = "src-row";
    row.innerHTML =
      '<span class="src-name">' + (SHORT_NAMES[src.name] || src.name) + '</span>' +
      '<span class="src-conf" style="color:' + confColor + '">' + confText + '</span>';
    srcRows.appendChild(row);
  });
}

document.addEventListener("DOMContentLoaded", function() {

  // Current tab URL + risk score
  chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
    var tabUrl = (tabs && tabs[0] && tabs[0].url) ? tabs[0].url : null;
    document.getElementById("cur-url").textContent = tabUrl || "—";

    if (!tabUrl || (!tabUrl.startsWith("http://") && !tabUrl.startsWith("https://"))) {
      document.getElementById("risk-status").textContent = "Not applicable";
      return;
    }

    chrome.runtime.sendMessage({ type: "CHECK_URL", url: tabUrl }, function(result) {
      if (chrome.runtime.lastError || !result) {
        document.getElementById("risk-status").textContent = "Unavailable";
        return;
      }
      renderRisk(result);
    });
  });

  // Cache stats
  chrome.runtime.sendMessage({ type: "GET_CACHE" }, function(res) {
    if (chrome.runtime.lastError || !res) return;
    var entries = res.entries || [];
    document.getElementById("st-checked").textContent = entries.length;
    document.getElementById("st-blocked").textContent = entries.filter(function(e) { return e.blocked; }).length;
    document.getElementById("st-safe").textContent    = entries.filter(function(e) { return !e.blocked; }).length;
  });

  // Load saved settings
  chrome.storage.local.get(null, function(all) {
    if (chrome.runtime.lastError) { all = {}; }

    // score_threshold stored as integer 10–90; fall back to 40 if old "threshold" key present
    var thresh          = (all.score_threshold !== undefined) ? parseInt(all.score_threshold, 10) : 40;
    var useAbuseIPDB    = (all.useAbuseIPDB !== false);
    var usePhishDestroy = (all.usePhishDestroy !== false);
    var useGoogleSB     = (all.useGoogleSB !== false);
    var useML           = (all.useML !== false);
    var abuseKey        = all.abuseipdb_api_key || "";
    var googleKey       = all.google_api_key || "";

    updateThreshDisplay(thresh);

    document.getElementById("toggle-abuse").checked  = useAbuseIPDB;
    document.getElementById("toggle-phish").checked  = usePhishDestroy;
    document.getElementById("toggle-google").checked = useGoogleSB;
    document.getElementById("toggle-ml").checked     = useML;

    if (abuseKey) {
      document.getElementById("abuse-key").value = abuseKey;
      document.getElementById("abuse-key-status").textContent = "✓ Key set";
      document.getElementById("abuse-key-status").style.color = "#34d399";
    }
    if (googleKey) {
      document.getElementById("google-key").value = googleKey;
      document.getElementById("google-key-status").textContent = "✓ Key set";
      document.getElementById("google-key-status").style.color = "#34d399";
    }

    updateStatusStrip(useAbuseIPDB, usePhishDestroy, useGoogleSB, useML, !!abuseKey, !!googleKey);
  });

  // Threshold slider
  document.getElementById("thresh-slider").addEventListener("input", function() {
    var v = parseInt(this.value, 10);
    updateThreshDisplay(v);
    chrome.storage.local.set({ score_threshold: v });
  });

  // API toggles
  document.getElementById("toggle-abuse").addEventListener("change", function() {
    chrome.storage.local.set({ useAbuseIPDB: this.checked });
    refreshStatus();
  });
  document.getElementById("toggle-phish").addEventListener("change", function() {
    chrome.storage.local.set({ usePhishDestroy: this.checked });
    refreshStatus();
  });
  document.getElementById("toggle-google").addEventListener("change", function() {
    chrome.storage.local.set({ useGoogleSB: this.checked });
    refreshStatus();
  });
  document.getElementById("toggle-ml").addEventListener("change", function() {
    chrome.storage.local.set({ useML: this.checked });
    refreshStatus();
  });

  // Save AbuseIPDB key
  document.getElementById("save-abuse-btn").addEventListener("click", function() {
    var key = document.getElementById("abuse-key").value.trim();
    if (!key) { showMsg("save-abuse-msg", "⚠ Enter a key first.", "#f43f5e"); return; }
    chrome.storage.local.set({ abuseipdb_api_key: key }, function() {
      document.getElementById("abuse-key-status").textContent = "✓ Key set";
      document.getElementById("abuse-key-status").style.color = "#34d399";
      showMsg("save-abuse-msg", "✓ Saved!", "#34d399");
      refreshStatus();
    });
  });

  // Save Google key
  document.getElementById("save-google-btn").addEventListener("click", function() {
    var key = document.getElementById("google-key").value.trim();
    if (!key) { showMsg("save-google-msg", "⚠ Enter a key first.", "#f43f5e"); return; }
    chrome.storage.local.set({ google_api_key: key }, function() {
      document.getElementById("google-key-status").textContent = "✓ Key set";
      document.getElementById("google-key-status").style.color = "#34d399";
      showMsg("save-google-msg", "✓ Saved!", "#34d399");
      refreshStatus();
    });
  });

});
