/**
 * The service worker shares recent scans across popups. Cache entries live
 * in memory for the lifetime of the worker.
 */

const API_BASE = "http://127.0.0.1:8000";
const CACHE_TTL_MS = 60 * 60 * 1000;
const MAX_ENTRIES = 500;
const cache = new Map();
const inFlight = new Map();
const stats = { hits: 0, misses: 0, coalesced: 0, network: 0 };
let cacheGeneration = 0;

// Versions before this one stored complete URLs and verdicts in IndexedDB.
const legacyCache = indexedDB.deleteDatabase("phishguard");
legacyCache.onerror = () => console.warn("PhishGuard could not clear its previous scan cache.");
legacyCache.onblocked = () => console.warn("PhishGuard is waiting for its previous scan cache to close.");

function cachedResult(url) {
  const entry = cache.get(url);
  if (!entry) return null;

  cache.delete(url);
  if (Date.now() >= entry.expiresAt) return null;

  cache.set(url, entry);
  return entry.result;
}

function saveResult(url, result) {
  cache.delete(url);
  cache.set(url, { result, expiresAt: Date.now() + CACHE_TTL_MS });
  if (cache.size > MAX_ENTRIES) {
    cache.delete(cache.keys().next().value);
  }
}

async function fetchScan(url, refresh) {
  const endpoint = new URL("/scan/", API_BASE);
  if (refresh) endpoint.searchParams.set("refresh", "true");

  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    redirect: "error",
    cache: "no-store",
    credentials: "omit",
    body: JSON.stringify({ url }),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ${response.statusText}`);
  }
  return response.json();
}

async function scan(url, { refresh = false } = {}) {
  if (refresh) {
    cache.delete(url);
  } else {
    const cached = cachedResult(url);
    if (cached) {
      stats.hits += 1;
      return { ...cached, fromCache: true };
    }
    stats.misses += 1;
  }

  const pending = inFlight.get(url);
  if (pending && (!refresh || pending.refresh)) {
    stats.coalesced += 1;
    return { ...(await pending.promise), coalescedInExtension: true };
  }

  const generation = cacheGeneration;
  const promise = fetchScan(url, refresh)
    .then((result) => {
      if (generation === cacheGeneration && inFlight.get(url)?.promise === promise) {
        saveResult(url, result);
      }
      return result;
    })
    .finally(() => {
      if (inFlight.get(url)?.promise === promise) inFlight.delete(url);
    });

  inFlight.set(url, { promise, refresh });
  stats.network += 1;
  return promise;
}

const BADGE = {
  safe: { text: "OK", color: "#10b981" },
  suspicious: { text: "!", color: "#f59e0b" },
  malicious: { text: "!!", color: "#ef4444" },
  indeterminate: { text: "?", color: "#64748b" },
};

async function setBadge(tabId, level) {
  if (typeof tabId !== "number") return;
  const badge = BADGE[level] || { text: "", color: "#64748b" };
  try {
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
  } catch {
    // The tab can close before a scan returns.
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const { action, url, tabId, refresh } = message || {};

  if (action === "scan") {
    scan(url, { refresh })
      .then((result) => {
        setBadge(tabId, result?.final?.threat_level);
        sendResponse({ ok: true, result });
      })
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (action === "getStats") {
    const lookups = stats.hits + stats.misses;
    sendResponse({
      ok: true,
      stats: {
        ...stats,
        cacheSize: cache.size,
        inFlight: inFlight.size,
        hitRate: lookups ? +(stats.hits / lookups).toFixed(3) : 0,
      },
    });
  }

  if (action === "clearCache") {
    cacheGeneration += 1;
    inFlight.clear();
    cache.clear();
    sendResponse({ ok: true });
  }

  return false;
});
