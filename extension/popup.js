/**
 * PhishGuard popup UI.
 *
 * Pure presentation: every scan, cache lookup and dedup decision happens in the
 * service worker (background.js), which survives this popup being closed.
 *
 * Note on field names. This file used to read `data.threat_score` and
 * `data.confidence`; the API has always returned `final` and `ml.confidence`.
 * Both reads were `undefined`, so `level` fell through to its "safe" default
 * and every site -- including confirmed phishing -- rendered as a green
 * SAFE 0/100 with "ML confidence: NaN%". The response shape is now mirrored by
 * `readResult()` in one place so a future API change breaks one function
 * instead of silently reporting everything as safe.
 */

const $ = (id) => document.getElementById(id);

const els = {
  currentUrl: $("current-url"),
  loading: $("loading-state"),
  resultCard: $("result-card"),
  errorState: $("error-state"),
  errorTitle: $("error-title"),
  errorDetail: $("error-detail"),
  rescanBtn: $("rescan-btn"),
  threatBadge: $("threat-badge"),
  threatIcon: $("threat-icon"),
  threatLabel: $("threat-label"),
  threatScore: $("threat-score"),
  confidence: $("confidence-text"),
  reasons: $("reasons-list"),
  forensics: $("forensics-grid"),
  responseTime: $("response-time"),
};

let activeUrl = null;
let activeTabId = null;

const THREAT_STYLES = {
  safe: {
    icon: "✅",
    border: "border-emerald-500/40",
    bg: "bg-emerald-500/10",
    label: "text-emerald-400",
    score: "text-emerald-300",
  },
  suspicious: {
    icon: "⚠️",
    border: "border-amber-500/40",
    bg: "bg-amber-500/10",
    label: "text-amber-400",
    score: "text-amber-300",
  },
  malicious: {
    icon: "🚨",
    border: "border-red-500/40",
    bg: "bg-red-500/10",
    label: "text-red-400",
    score: "text-red-300",
  },
  indeterminate: {
    icon: "?",
    border: "border-slate-700",
    bg: "bg-slate-800/60",
    label: "text-slate-300",
    score: "text-slate-300",
  },
};

/* ------------------------------------------------------------------ */
/* View state                                                          */
/* ------------------------------------------------------------------ */

function show(view) {
  els.loading.classList.toggle("hidden", view !== "loading");
  els.resultCard.classList.toggle("hidden", view !== "result");
  els.errorState.classList.toggle("hidden", view !== "error");
  els.rescanBtn.classList.toggle("hidden", view === "loading");
}

function showError(title, detail) {
  els.errorTitle.textContent = title;
  // textContent, not innerHTML: `detail` can carry a server-supplied error
  // string, and the popup runs with extension privileges.
  els.errorDetail.textContent = detail;
  show("error");
}

/* ------------------------------------------------------------------ */
/* Response mapping                                                    */
/* ------------------------------------------------------------------ */

/** Single place that knows the /scan response shape. */
function readResult(data) {
  const final = data.final || {};
  const ml = data.ml || {};
  const forensics = data.forensics || {};
  return {
    level: Object.hasOwn(THREAT_STYLES, final.threat_level) ? final.threat_level : "indeterminate",
    score: Number.isFinite(final.score) ? final.score : 0,
    reasons: Array.isArray(final.reasons) ? final.reasons : [],
    confidence: Number.isFinite(ml.confidence) ? ml.confidence : null,
    signals: Array.isArray(ml.top_signals) ? ml.top_signals : [],
    whois: forensics.whois || {},
    dns: forensics.dns || {},
    typo: forensics.typosquatting || {},
    domain: data.domain || "",
    responseMs: data.response_time_ms,
    cached: Boolean(data.cached || data.fromCache),
    coalesced: Boolean(data.coalesced || data.coalescedInExtension),
  };
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

function addTile(label, value, warn) {
  const tile = document.createElement("div");
  tile.className = `bg-slate-800/60 rounded-lg px-2.5 py-2 ${
    warn ? "border border-amber-500/30" : ""
  }`;

  const caption = document.createElement("p");
  caption.className = "text-[10px] uppercase tracking-wider text-slate-500";
  caption.textContent = label;

  const body = document.createElement("p");
  body.className = `text-xs font-medium ${warn ? "text-amber-400" : "text-slate-300"}`;
  body.textContent = value;

  tile.append(caption, body);
  els.forensics.appendChild(tile);
}

function renderResult(data) {
  const r = readResult(data);
  const style = THREAT_STYLES[r.level];

  els.threatBadge.className = `rounded-xl p-4 mb-3 border ${style.border} ${style.bg}`;
  els.threatIcon.textContent = style.icon;
  els.threatLabel.textContent = r.level.toUpperCase();
  els.threatLabel.className = `text-sm font-bold uppercase tracking-wider ${style.label}`;
  els.threatScore.textContent = r.level === "indeterminate" ? "—" : `${r.score}/100`;
  els.threatScore.className = `text-2xl font-bold ${style.score}`;
  els.confidence.textContent =
    r.confidence === null
      ? "Model unavailable. Only non-model evidence was considered."
      : `ML ensemble confidence: ${(r.confidence * 100).toFixed(1)}%`;

  els.reasons.textContent = "";
  const lines = r.reasons.length ? r.reasons : ["No threat indicators found"];
  for (const reason of lines) {
    const li = document.createElement("li");
    li.className = "flex items-start gap-1.5";
    const bullet = document.createElement("span");
    bullet.className = "text-slate-500 mt-0.5";
    bullet.textContent = "•";
    const text = document.createElement("span");
    text.textContent = reason;
    li.append(bullet, text);
    els.reasons.appendChild(li);
  }

  els.forensics.textContent = "";
  if (r.whois.available) {
    addTile(
      "Domain Age",
      r.whois.domain_age_days != null ? `${r.whois.domain_age_days} days` : "Unknown",
      Boolean(r.whois.is_newly_registered)
    );
    addTile("Registrar", r.whois.registrar || "Unknown", false);
  }
  if (r.dns.available) {
    addTile("A Record", r.dns.has_a_record ? "Yes" : "No", !r.dns.has_a_record);
    addTile("MX Record", r.dns.has_mx_record ? "Yes" : "No", !r.dns.has_mx_record);
  }
  if (r.typo.is_typosquat) {
    addTile(
      "Typosquat",
      `${r.typo.original_brand} (${r.typo.detection || "edit distance"})`,
      true
    );
  }
  for (const signal of r.signals.slice(0, 2)) {
    addTile("Signal", signal.explanation, true);
  }

  const parts = [];
  if (Number.isFinite(r.responseMs)) parts.push(`${r.responseMs.toFixed(0)}ms`);
  if (r.cached) parts.push("cached");
  if (r.coalesced) parts.push("deduplicated");
  els.responseTime.textContent = parts.length ? `Scanned in ${parts.join(" · ")}` : "";

  show("result");
}

/* ------------------------------------------------------------------ */
/* Scanning                                                            */
/* ------------------------------------------------------------------ */

function requestScan(url, refresh) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(
      { action: "scan", url, tabId: activeTabId, refresh },
      (response) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(response || { ok: false, error: "No response from service worker" });
      }
    );
  });
}

async function scan(url, { refresh = false } = {}) {
  show("loading");
  const response = await requestScan(url, refresh);

  if (response.ok) {
    renderResult(response.result);
    return;
  }

  const message = response.error || "Unknown error";
  if (/failed to fetch|networkerror|load failed/i.test(message)) {
    showError(
      "Backend not running",
      "Start the API with:  python backend/main.py  (expected at http://localhost:8000)"
    );
  } else {
    showError("Scan failed", message);
  }
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */

document.addEventListener("DOMContentLoaded", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    const url = tab?.url;
    activeTabId = tab?.id ?? null;

    if (!url || !/^https?:\/\//i.test(url)) {
      els.currentUrl.textContent = url || "N/A";
      showError(
        "Cannot scan this page",
        "Only http:// and https:// pages can be scanned. Browser-internal pages are out of scope."
      );
      return;
    }

    // Keep the real URL in a variable rather than re-reading it from the DOM.
    // The element is styled with `truncate`, and reading it back for a rescan
    // is one CSS change away from sending a clipped URL to the API.
    activeUrl = url;
    els.currentUrl.textContent = url;
    els.currentUrl.title = url;
    scan(url);
  });

  els.rescanBtn.addEventListener("click", () => {
    if (activeUrl) scan(activeUrl, { refresh: true });
  });
});
