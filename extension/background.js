/**
 * PhishGuard MV3 service worker.
 *
 * Owns the three things that must survive a popup being closed:
 *   1. the IndexedDB scan cache,
 *   2. the in-flight request map,
 *   3. the single fetch path to the API.
 *
 * The popup is deliberately dumb. A Chrome popup is destroyed the moment it
 * loses focus, so anything it owns dies with it -- a scan started in the popup
 * is cancelled mid-flight when the user clicks away, and a cache it holds is
 * empty on every open. The service worker outlives it, so it holds all state.
 *
 * IndexedDB rather than chrome.storage.local: storage.local serialises the
 * whole value on every write, caps out at ~10MB total, and has no indexes, so
 * "evict the oldest entries" means reading every record back. IndexedDB gives
 * us a keyed store with an index on insertion time, which is what an LRU
 * actually needs.
 */

const API_BASE = "http://localhost:8000";
const DB_NAME = "phishguard";
const DB_VERSION = 1;
const STORE = "scans";
const CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour, matching the server-side LRU
const MAX_ENTRIES = 500;

/* ------------------------------------------------------------------ */
/* IndexedDB                                                           */
/* ------------------------------------------------------------------ */

let dbPromise = null;

function openDB() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) {
        const store = db.createObjectStore(STORE, { keyPath: "domain" });
        // Indexed so eviction and expiry are range scans rather than a full
        // read of every cached scan.
        store.createIndex("cachedAt", "cachedAt");
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return dbPromise;
}

function tx(store, mode, fn) {
  return openDB().then(
    (db) =>
      new Promise((resolve, reject) => {
        const transaction = db.transaction(store, mode);
        const request = fn(transaction.objectStore(store));
        transaction.onerror = () => reject(transaction.error);
        if (request) {
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        } else {
          transaction.oncomplete = () => resolve();
        }
      })
  );
}

async function cacheGet(domain) {
  try {
    const entry = await tx(STORE, "readonly", (store) => store.get(domain));
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      await cacheDelete(domain);
      return null;
    }
    return entry.result;
  } catch (err) {
    // A broken cache must never break scanning.
    console.warn("PhishGuard: cache read failed", err);
    return null;
  }
}

async function cacheSet(domain, result) {
  try {
    await tx(STORE, "readwrite", (store) =>
      store.put({
        domain,
        result,
        cachedAt: Date.now(),
        expiresAt: Date.now() + CACHE_TTL_MS,
      })
    );
    await evictOverflow();
  } catch (err) {
    console.warn("PhishGuard: cache write failed", err);
  }
}

async function cacheDelete(domain) {
  try {
    await tx(STORE, "readwrite", (store) => store.delete(domain));
  } catch (err) {
    console.warn("PhishGuard: cache delete failed", err);
  }
}

/** Trim the store back to MAX_ENTRIES, oldest first. */
async function evictOverflow() {
  try {
    const count = await tx(STORE, "readonly", (store) => store.count());
    if (count <= MAX_ENTRIES) return;
    const excess = count - MAX_ENTRIES;
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, "readwrite");
      const cursorRequest = transaction
        .objectStore(STORE)
        .index("cachedAt")
        .openCursor();
      let removed = 0;
      cursorRequest.onsuccess = () => {
        const cursor = cursorRequest.result;
        if (!cursor || removed >= excess) return resolve();
        cursor.delete();
        removed += 1;
        cursor.continue();
      };
      transaction.onerror = () => reject(transaction.error);
    });
  } catch (err) {
    console.warn("PhishGuard: eviction failed", err);
  }
}

/* ------------------------------------------------------------------ */
/* In-flight deduplication                                             */
/* ------------------------------------------------------------------ */

/**
 * Promises for scans currently in progress, keyed by domain.
 *
 * Without this, opening the popup, closing it and reopening it fires three
 * independent scans of the same domain before the first one returns, and each
 * costs a full WHOIS + DNS + three reputation lookups on the server. With it,
 * later callers attach to the promise the first caller created.
 *
 * Lives in memory on purpose: "in flight" is only meaningful while this worker
 * is alive, and if Chrome tears the worker down the requests died with it.
 */
const inFlight = new Map();
const stats = { hits: 0, misses: 0, coalesced: 0, network: 0 };

function domainKey(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

async function fetchScan(url) {
  const response = await fetch(`${API_BASE}/scan/`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ${response.statusText}`);
  }
  return response.json();
}

async function scan(url, { refresh = false } = {}) {
  const key = domainKey(url);

  if (!refresh) {
    const cached = await cacheGet(key);
    if (cached) {
      stats.hits += 1;
      return { ...cached, fromCache: true };
    }
    stats.misses += 1;

    const pending = inFlight.get(key);
    if (pending) {
      stats.coalesced += 1;
      return { ...(await pending), coalescedInExtension: true };
    }
  }

  const promise = fetchScan(url)
    .then(async (result) => {
      await cacheSet(key, result);
      return result;
    })
    .finally(() => {
      // Always clear, even on failure: a rejected promise left in the map
      // would make every later scan of this domain replay the same error.
      inFlight.delete(key);
    });

  inFlight.set(key, promise);
  stats.network += 1;
  return promise;
}

/* ------------------------------------------------------------------ */
/* Toolbar badge                                                       */
/* ------------------------------------------------------------------ */

const BADGE = {
  safe: { text: "OK", color: "#10b981" },
  suspicious: { text: "!", color: "#f59e0b" },
  malicious: { text: "!!", color: "#ef4444" },
};

async function setBadge(tabId, level) {
  if (typeof tabId !== "number") return;
  const badge = BADGE[level] || { text: "", color: "#64748b" };
  try {
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
  } catch {
    /* tab closed before the scan returned */
  }
}

/* ------------------------------------------------------------------ */
/* Messaging                                                           */
/* ------------------------------------------------------------------ */

chrome.runtime.onInstalled.addListener(({ reason }) => {
  console.log(`PhishGuard installed (${reason})`);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const { action, url, tabId, refresh } = message || {};

  if (action === "scan") {
    scan(url, { refresh })
      .then((result) => {
        setBadge(tabId, result?.final?.threat_level);
        sendResponse({ ok: true, result });
      })
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true; // keep the message channel open for the async response
  }

  if (action === "getStats") {
    tx(STORE, "readonly", (store) => store.count())
      .then((size) => {
        const lookups = stats.hits + stats.misses;
        sendResponse({
          ok: true,
          stats: {
            ...stats,
            cacheSize: size,
            inFlight: inFlight.size,
            hitRate: lookups ? +(stats.hits / lookups).toFixed(3) : 0,
          },
        });
      })
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (action === "clearCache") {
    tx(STORE, "readwrite", (store) => store.clear())
      .then(() => sendResponse({ ok: true }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  return false;
});
