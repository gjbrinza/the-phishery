// The Phishery — Blocked Page Script

window.onload = function() {

  var p = new URLSearchParams(location.search);

  var originalUrl    = p.get("url")            || "";
  var riskScore      = parseFloat(p.get("riskScore")      || "0");
  var scoreThreshold = parseFloat(p.get("scoreThreshold") || "0.4");
  var totalEnabled   = parseInt(p.get("totalEnabled")     || "4", 10);
  var flaggedBy      = p.get("flaggedBy") || "—";
  var sourcesRaw     = p.get("sources")   || "[]";

  var sources = [];
  try { sources = JSON.parse(sourcesRaw); } catch(e) { sources = []; }

  var riskPct   = Math.round(riskScore      * 100);
  var threshPct = Math.round(scoreThreshold * 100);

  // ── Populate fields ────────────────────────────────────────────────────────

  document.getElementById("url-display").textContent = originalUrl || "Unknown";
  document.getElementById("flagged-by").textContent  = flaggedBy;
  document.getElementById("ts-display").textContent  = new Date().toLocaleTimeString();

  // Risk score in place of the old vote counter
  var voteEl = document.getElementById("vote-display");
  voteEl.innerHTML = riskPct + '<span>%</span>';

  // Verdict headline scales with severity
  var headline =
    riskPct >= 85 ? "Very high phishing confidence — access blocked" :
    riskPct >= 65 ? "Strong phishing signals detected" :
    riskPct >= 45 ? "Phishing signals detected" :
                    "Suspicious URL — blocked by threshold";
  document.getElementById("verdict-headline").textContent = headline;

  // ── Score bar (replaces threshold pips) ───────────────────────────────────

  var pipRow = document.getElementById("pip-row");

  // Container
  pipRow.style.cssText =
    "flex:1; position:relative; height:8px; background:var(--border); " +
    "border-radius:4px; overflow:visible;";

  // Filled portion (risk score)
  var fill = document.createElement("div");
  fill.style.cssText =
    "position:absolute; left:0; top:0; height:100%; border-radius:4px; " +
    "background:var(--red); width:" + Math.min(riskPct, 100) + "%;";
  pipRow.appendChild(fill);

  // Threshold marker
  var marker = document.createElement("div");
  marker.title = "Block threshold: " + threshPct + "%";
  marker.style.cssText =
    "position:absolute; left:" + threshPct + "%; top:-5px; " +
    "transform:translateX(-50%); width:2px; height:18px; " +
    "background:var(--yellow); border-radius:1px;";
  pipRow.appendChild(marker);

  // Threshold description
  document.getElementById("threshold-desc").textContent =
    "Score " + riskPct + "% \u2265 threshold " + threshPct + "%";

  // ── API cards ──────────────────────────────────────────────────────────────

  var grid = document.getElementById("api-grid");

  if (sources.length === 0) {
    grid.innerHTML = '<div style="color:var(--muted);font-size:12px;padding:12px;">No source data available.</div>';
  }

  sources.forEach(function(src) {
    var cardClass, badgeClass, badgeText;

    if (!src.enabled || src.reason === "Disabled") {
      cardClass = "api-card disabled"; badgeClass = "badge-disabled"; badgeText = "OFF";
    } else if (src.flagged) {
      cardClass = "api-card flagged";  badgeClass = "badge-flagged";  badgeText = "FLAGGED";
    } else if (src.reason && (src.reason.toLowerCase().indexOf("error") !== -1 ||
                               src.reason.toLowerCase().indexOf("failed") !== -1)) {
      cardClass = "api-card error";    badgeClass = "badge-error";    badgeText = "ERROR";
    } else {
      cardClass = "api-card safe";     badgeClass = "badge-safe";     badgeText = "CLEAN";
    }

    // Confidence bar for each source
    var confPct = (src.confidence !== null && src.confidence !== undefined)
      ? Math.round(src.confidence * 100)
      : null;

    // Primary score display
    var scoreVal, scoreLbl;
    if (src.name === "AbuseIPDB" && src.score !== null && src.score !== undefined) {
      scoreVal = src.score + "%"; scoreLbl = "Abuse Score";
    } else if (src.name === "PhishDestroy" && src.score !== null && src.score !== undefined) {
      scoreVal = src.score + "/100"; scoreLbl = "Risk Score";
    } else if (src.name === "Google Safe Browsing") {
      scoreVal = src.flagged ? "HIT" : (src.enabled ? "MISS" : "—");
      scoreLbl = "Threat Match";
    } else if (src.name === "PUCNN ML" && src.confidence !== null && src.confidence !== undefined) {
      scoreVal = Math.round(src.confidence * 100) + "%";
      scoreLbl = "Phishing Prob";
    } else {
      scoreVal = "—"; scoreLbl = "Score";
    }

    // Confidence chip shown below the primary score
    var confChip = "";
    if (confPct !== null && src.name !== "PUCNN ML") {
      // For non-ML sources, show the normalized confidence as a secondary indicator
      var confColor = confPct >= 65 ? "var(--red)" : confPct >= 35 ? "var(--yellow)" : "var(--green)";
      confChip =
        '<div style="font-size:10px;color:var(--muted);margin-top:4px;">' +
          'Confidence: <span style="color:' + confColor + ';font-weight:600;">' + confPct + '%</span>' +
        '</div>';
    }

    var chips = "";
    if (src.ip)              chips += '<span class="detail-chip">IP: '        + src.ip              + '</span>';
    if (src.totalReports)    chips += '<span class="detail-chip">'             + src.totalReports    + ' reports</span>';
    if (src.phishingReports) chips += '<span class="detail-chip">'             + src.phishingReports + ' phishing</span>';
    if (src.severity && src.severity !== "none")
                             chips += '<span class="detail-chip">sev: '        + src.severity        + '</span>';
    if (src.threats)         chips += '<span class="detail-chip">'             + src.threats         + '</span>';
    if (src.flags) {
      src.flags.split(", ").slice(0, 2).forEach(function(f) {
        chips += '<span class="detail-chip">' + f + '</span>';
      });
    }

    var card = document.createElement("div");
    card.className = cardClass;
    card.innerHTML =
      '<div class="api-card-header">' +
        '<span class="api-name">' + src.name + '</span>' +
        '<span class="api-badge ' + badgeClass + '">' + badgeText + '</span>' +
      '</div>' +
      '<div class="api-score">'       + scoreVal   + '</div>' +
      '<div class="api-score-label">' + scoreLbl   + '</div>' +
      confChip +
      '<div class="api-reason">'      + (src.reason || "—") + '</div>' +
      (chips ? '<div class="detail-row">' + chips + '</div>' : '');

    grid.appendChild(card);
  });

  // ── Weighted score breakdown row ──────────────────────────────────────────

  var breakdownEl = document.createElement("div");
  breakdownEl.style.cssText =
    "background:var(--surface); border:1px solid var(--border); border-radius:8px; " +
    "padding:12px 16px; margin-bottom:20px; font-size:11px; " +
    "font-family:'IBM Plex Mono',monospace; color:var(--muted);";

  var parts = sources
    .filter(function(s) { return s.enabled && s.confidence !== null && s.confidence !== undefined; })
    .map(function(s) { return s.name.split(" ")[0] + "\u00a0" + Math.round(s.confidence * 100) + "%"; });

  breakdownEl.innerHTML =
    '<span style="color:var(--blue);text-transform:uppercase;letter-spacing:.1em;font-size:9px;">Weighted Score Breakdown</span><br/>' +
    '<span style="color:var(--text);font-size:13px;font-weight:600;">' + riskPct + '% risk</span>' +
    (parts.length ? ' &nbsp;=&nbsp; ' + parts.join(' \u00b7 ') : '') +
    ' &nbsp;(threshold: ' + threshPct + '%)';

  // Insert before the threshold bar
  var threshBar = document.querySelector(".threshold-bar");
  threshBar.parentNode.insertBefore(breakdownEl, threshBar);

  // ── Button listeners ───────────────────────────────────────────────────────

  document.getElementById("btn-back").addEventListener("click", function() {
    if (history.length > 1) history.go(-2);
    else window.close();
  });

  document.getElementById("btn-proceed").addEventListener("click", function() {
    document.getElementById("modal").classList.add("open");
  });

  document.getElementById("btn-cancel").addEventListener("click", function() {
    document.getElementById("modal").classList.remove("open");
  });

  document.getElementById("btn-confirm-proceed").addEventListener("click", function() {
    if (!originalUrl) return;
    chrome.runtime.sendMessage({ type: "PROCEED_ANYWAY", url: originalUrl }, function() {
      window.location.href = originalUrl;
    });
  });

};
