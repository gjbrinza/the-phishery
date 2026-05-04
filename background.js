// The Phishery — Background Service Worker
// Runs AbuseIPDB, PhishDestroy, Google Safe Browsing, and PUCNN ML in parallel.
// Each source returns a confidence score (0–1). A weighted average produces a
// single risk score, which is compared against a configurable % threshold.

importScripts("model/pucnnv3_model.js");

const CACHE_DURATION_MS = 1440 * 60 * 1000; // 24 hours
const urlCache = new Map();

// ─── Source weights ───────────────────────────────────────────────────────────
// Must be positive; they are renormalized at runtime so only enabled + available
// sources contribute. Higher weight = more influence on final risk score.
const SOURCE_WEIGHTS = {
  "Google Safe Browsing": 0.35, // curated threat intel, very low false-positive rate
  "AbuseIPDB":            0.25, // IP reputation + phishing-specific report count
  "PUCNN ML":             0.25, // 93% test accuracy — catches novel/zero-day URLs APIs miss
  "PhishDestroy":         0.15, // domain blocklist, decent coverage
};

// ─── Defaults ─────────────────────────────────────────────────────────────────
const DEFAULT_SETTINGS = {
  score_threshold: 40,   // block if weighted risk score >= this % (integer 10–90)
  useAbuseIPDB: true,
  usePhishDestroy: true,
  useGoogleSB: true,
  useML: true,
  abuseipdb_api_key: "",
  google_api_key: "",
  abuseipdb_score_threshold: 25, // minimum abuse confidence % to count IPDB as flagged
};

async function getSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get(DEFAULT_SETTINGS, (res) => resolve(res));
  });
}

// ─── Cache helpers ────────────────────────────────────────────────────────────
function getCached(url) {
  const e = urlCache.get(url);
  if (!e) return null;
  if (Date.now() - e.timestamp > CACHE_DURATION_MS) { urlCache.delete(url); return null; }
  return e;
}
function setCache(url, result) {
  urlCache.set(url, { ...result, timestamp: Date.now() });
}

// ─── Utility ──────────────────────────────────────────────────────────────────
function hostname(url) {
  try { return new URL(url).hostname; } catch { return null; }
}
function isLocal(host) {
  return !host || host === "localhost" || host.startsWith("127.") ||
    host.startsWith("192.168.") || host.startsWith("10.") || host === "::1";
}
async function resolveToIP(host) {
  try {
    const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`);
    const d = await r.json();
    return d?.Answer?.find(x => x.type === 1)?.data || null;
  } catch { return null; }
}

// ─── API Checkers ─────────────────────────────────────────────────────────────
// Each checker returns:
//   flagged    {boolean}      — used for card display color on blocked page
//   confidence {number|null}  — 0.0–1.0 phishing probability; null = excluded from scoring
//                               (disabled, no API key, DNS fail, or network error)

// 1. AbuseIPDB
async function checkAbuseIPDB(url, settings) {
  const base = { name: "AbuseIPDB", flagged: false, confidence: null, score: null, reason: "", enabled: settings.useAbuseIPDB };
  if (!settings.useAbuseIPDB)       return { ...base, reason: "Disabled" };
  if (!settings.abuseipdb_api_key)  return { ...base, reason: "No API key" };

  const host = hostname(url);
  if (isLocal(host)) return { ...base, reason: "Local address" };

  const ip = await resolveToIP(host);
  if (!ip) return { ...base, reason: "DNS resolution failed" };

  try {
    const res = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
      { headers: { Key: settings.abuseipdb_api_key, Accept: "application/json" } }
    );
    if (!res.ok) return { ...base, reason: `API error ${res.status}` };

    const data = await res.json();
    const score          = data?.data?.abuseConfidenceScore ?? 0;
    const totalReports   = data?.data?.totalReports ?? 0;
    const phishingReports = (data?.data?.reports ?? []).filter(r =>
      Array.isArray(r.categories) && r.categories.includes(9)
    ).length;

    const flagged = score >= settings.abuseipdb_score_threshold || phishingReports > 0;

    // Confidence: take the larger of the abuse score and phishing-report signal.
    // Each phishing report contributes 10 confidence points (capped at 100%).
    const scoreConf  = score / 100;
    const phishConf  = Math.min(1.0, phishingReports * 0.10);
    const confidence = Math.min(1.0, Math.max(scoreConf, phishConf));

    return {
      ...base, flagged, confidence, score, ip, totalReports, phishingReports,
      reason: flagged
        ? (phishingReports > 0 ? `${phishingReports} phishing report(s)` : `Abuse score ${score}%`)
        : `Clean (score ${score}%)`,
    };
  } catch (e) {
    return { ...base, reason: `Network error: ${e.message}` };
  }
}

// 2. PhishDestroy
async function checkPhishDestroy(url, settings) {
  const base = { name: "PhishDestroy", flagged: false, confidence: null, score: null, reason: "", enabled: settings.usePhishDestroy };
  if (!settings.usePhishDestroy) return { ...base, reason: "Disabled" };

  const host = hostname(url);
  if (isLocal(host)) return { ...base, reason: "Local address" };

  try {
    const res = await fetch(`https://api.destroy.tools/v1/check?domain=${encodeURIComponent(host)}`);
    if (!res.ok) return { ...base, reason: `API error ${res.status}` };

    const data     = await res.json();
    const flagged  = data?.threat === true;
    const severity = data?.severity || "none";
    const score    = data?.risk_score ?? 0;
    const flags    = (data?.flags || []).join(", ");

    // If explicitly marked as a threat, floor confidence at 0.65 regardless of score.
    const riskConf   = score / 100;
    const confidence = flagged ? Math.max(0.65, riskConf) : riskConf;

    return {
      ...base, flagged, confidence, score, severity, flags,
      reason: flagged
        ? `Threat detected — severity: ${severity}, score: ${score}/100`
        : `Clean (score ${score}/100)`,
    };
  } catch (e) {
    return { ...base, reason: `Network error: ${e.message}` };
  }
}

// 3. Google Safe Browsing v4
async function checkGoogleSafeBrowsing(url, settings) {
  const base = { name: "Google Safe Browsing", flagged: false, confidence: null, score: null, reason: "", enabled: settings.useGoogleSB };
  if (!settings.useGoogleSB)     return { ...base, reason: "Disabled" };
  if (!settings.google_api_key)  return { ...base, reason: "No API key" };

  const host = hostname(url);
  if (isLocal(host)) return { ...base, reason: "Local address" };

  const body = {
    client: { clientId: "the-phishery", clientVersion: "1.1.0" },
    threatInfo: {
      threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
      platformTypes: ["ANY_PLATFORM"],
      threatEntryTypes: ["URL"],
      threatEntries: [{ url }],
    },
  };

  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${settings.google_api_key}`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    );
    if (!res.ok) return { ...base, reason: `API error ${res.status}` };

    const data    = await res.json();
    const matches = data?.matches || [];
    const flagged = matches.length > 0;
    const threats = [...new Set(matches.map(m => m.threatType))].join(", ");

    // SOCIAL_ENGINEERING is the phishing category — treat as maximum confidence.
    // Other threat types (malware, etc.) are slightly lower.
    const confidence = !flagged ? 0.0
      : threats.includes("SOCIAL_ENGINEERING") ? 1.0
      : 0.85;

    return {
      ...base, flagged, confidence, threats,
      reason: flagged ? `Matched threat types: ${threats}` : "Not in threat lists",
    };
  } catch (e) {
    return { ...base, reason: `Network error: ${e.message}` };
  }
}

// 4. PUCNN v3 — on-device ML model
async function checkPUCNN(url, settings) {
  const base = { name: "PUCNN ML", flagged: false, confidence: null, score: null, reason: "", enabled: settings.useML };
  if (!settings.useML) return { ...base, reason: "Disabled" };

  const host = hostname(url);
  if (isLocal(host)) return { ...base, reason: "Local address" };

  try {
    const prob       = await pucnnInfer(url);
    const confidence = prob;            // already 0–1
    const flagged    = prob >= 0.5;     // shown on card; blocking uses weighted score
    const pct        = Math.round(prob * 100);

    return {
      ...base, flagged, confidence, score: prob,
      reason: `ML: ${pct}% phishing probability`,
    };
  } catch (e) {
    return { ...base, reason: `ML error: ${e.message}` };
  }
}

// ─── Main orchestrator ────────────────────────────────────────────────────────
async function runChecks(url) {
  const settings = await getSettings();

  const [abuseResult, phishResult, googleResult, mlResult] = await Promise.all([
    checkAbuseIPDB(url, settings),
    checkPhishDestroy(url, settings),
    checkGoogleSafeBrowsing(url, settings),
    checkPUCNN(url, settings),
  ]);

  const sources        = [abuseResult, phishResult, googleResult, mlResult];
  const enabledSources = sources.filter(s => s.enabled);
  const flaggedSources = enabledSources.filter(s => s.flagged);

  // Weighted risk score — only sources that are enabled AND returned a valid
  // confidence value (not null) contribute. Weights are renormalized on the fly
  // so the score is always in [0, 1] regardless of which sources are active.
  let weightedSum = 0;
  let totalWeight = 0;
  for (const src of sources) {
    if (src.enabled && src.confidence !== null && src.confidence !== undefined) {
      const w = SOURCE_WEIGHTS[src.name] || 0;
      weightedSum += w * src.confidence;
      totalWeight += w;
    }
  }
  const riskScore      = totalWeight > 0 ? weightedSum / totalWeight : 0;
  const scoreThreshold = (settings.score_threshold || 40) / 100;
  const blocked        = riskScore >= scoreThreshold;

  return {
    url,
    blocked,
    riskScore,
    scoreThreshold,
    totalEnabled: enabledSources.length,
    sources,
    flaggedNames: flaggedSources.map(s => s.name),
    checkedAt: Date.now(),
  };
}

// ─── Navigation interception ──────────────────────────────────────────────────
async function handleNavigation(tabId, url) {
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;
  if (url.includes(chrome.runtime.id)) return;

  chrome.action.setBadgeText({ text: "...", tabId });
  chrome.action.setBadgeBackgroundColor({ color: "#6366f1", tabId });

  const cached = getCached(url);
  if (cached) { applyVerdict(tabId, url, cached); return; }

  const result = await runChecks(url);
  setCache(url, result);
  applyVerdict(tabId, url, result);
}

function applyVerdict(tabId, url, result) {
  if (result.blocked) {
    const params = new URLSearchParams({
      url,
      riskScore:      result.riskScore,
      scoreThreshold: result.scoreThreshold,
      totalEnabled:   result.totalEnabled,
      flaggedBy:      result.flaggedNames.join(", "),
      sources:        JSON.stringify(result.sources),
    });
    chrome.tabs.update(tabId, { url: chrome.runtime.getURL("blocked.html") + "?" + params.toString() });
    chrome.action.setBadgeText({ text: "✗", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#ef4444", tabId });
  } else {
    chrome.action.setBadgeText({ text: "✓", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#10b981", tabId });
  }
}

// ─── Listeners ────────────────────────────────────────────────────────────────
chrome.webNavigation.onCommitted.addListener(
  (details) => {
    if (details.frameId !== 0) return;
    handleNavigation(details.tabId, details.url);
  },
  { url: [{ schemes: ["http", "https"] }] }
);

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && tab.url) {
    handleNavigation(tabId, tab.url);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "CHECK_URL") {
    const cached = getCached(msg.url);
    if (cached) { sendResponse(cached); return true; }
    runChecks(msg.url).then(result => { setCache(msg.url, result); sendResponse(result); });
    return true;
  }
  if (msg.type === "PROCEED_ANYWAY") {
    setCache(msg.url, { blocked: false, bypassed: true, sources: [] });
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === "GET_CACHE") {
    const entries = [];
    for (const [url, val] of urlCache.entries()) entries.push({ url, ...val });
    sendResponse({ entries });
    return true;
  }
  if (msg.type === "RECHECK_URL") {
    urlCache.delete(msg.url);
    runChecks(msg.url).then(result => { setCache(msg.url, result); sendResponse(result); });
    return true;
  }
});

// Pre-warm ML weights on service worker start
pucnnPreload().catch(() => {});
