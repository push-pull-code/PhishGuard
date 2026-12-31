const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const workerSource = readFileSync(join(__dirname, "../extension/background.js"), "utf8");

function connectWorker() {
  let listener;
  const requests = [];
  runInNewContext(workerSource, {
    URL,
    console,
    indexedDB: {
      deleteDatabase(name) {
        assert.equal(name, "phishguard");
        return {};
      },
    },
    chrome: {
      runtime: { onMessage: { addListener(handler) { listener = handler; } } },
    },
    fetch(endpoint, options) {
      const { url } = JSON.parse(options.body);
      return new Promise((resolve) => {
        requests.push({
          endpoint,
          url,
          finish: () => resolve({ ok: true, json: async () => ({ url }) }),
        });
      });
    },
  });
  const send = (message) => new Promise((resolve) => listener(message, {}, resolve));
  return { send, requests };
}

test("same-host URLs have different verdicts and repeated URLs share work", async () => {
  const { send, requests } = connectWorker();
  const first = "https://example.test/page?view=first";
  const second = "https://example.test/page?view=second";
  const scans = [
    send({ action: "scan", url: first }),
    send({ action: "scan", url: second }),
    send({ action: "scan", url: first }),
  ];
  assert.deepEqual(requests.map(({ url }) => url), [first, second]);
  requests.forEach(({ finish }) => finish());

  const results = await Promise.all(scans);
  assert.deepEqual(results.map(({ result }) => result.url), [first, second, first]);
  assert.equal(results[2].result.coalescedInExtension, true);
  assert.equal((await send({ action: "scan", url: second })).result.fromCache, true);
});

test("refresh reaches the API and a cleared cache stays empty", async () => {
  const { send, requests } = connectWorker();
  const url = "https://example.test/page";
  const scan = send({ action: "scan", url, refresh: true });
  assert.equal(requests[0].endpoint.searchParams.get("refresh"), "true");
  await send({ action: "clearCache" });
  requests[0].finish();
  await scan;
  assert.equal((await send({ action: "getStats" })).stats.cacheSize, 0);
});

test("a refresh does not reuse an earlier request that could be served from the API cache", async () => {
  const { send, requests } = connectWorker();
  const url = "https://example.test/page";
  const ordinary = send({ action: "scan", url });
  const refreshed = send({ action: "scan", url, refresh: true });
  assert.equal(requests.length, 2);
  assert.equal(requests[1].endpoint.searchParams.get("refresh"), "true");
  requests[1].finish();
  await refreshed;
  requests[0].finish();
  await ordinary;
  assert.equal((await send({ action: "getStats" })).stats.cacheSize, 1);
});
