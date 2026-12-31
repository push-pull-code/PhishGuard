"""Measure what a scan actually costs, end to end.

Run:
    python ml/bench_latency.py                 # offline stages only
    python ml/bench_latency.py --network       # include the live lookups

The model is not the interesting number. Inference is ~20ms; a cold scan is
dominated by WHOIS and the reputation feeds, which is the entire reason the
caching and coalescing layers exist. This reports all three regimes separately,
because quoting one average across them tells the reader nothing:

  * **cold, with network** -- nothing cached, every external lookup made
  * **offline** -- de-obfuscation, features, ensemble, scoring; no network
  * **cached** -- the second request for the same URL

Results land in `ml/artifacts/latency.json`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
from pathlib import Path

_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_DIR)
for path in (_ROOT, _DIR, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

from app.engine import load_model  # noqa: E402
from services.cache import LRUCache  # noqa: E402
from services.scanner import configured_enrichment, perform_scan  # noqa: E402

OUTPUT_PATH = Path(_DIR) / "artifacts" / "latency-local.json"

# A spread of real shapes: short and long, bare and deep, resolvable and not.
URLS = [
    "https://www.google.com/search?q=test",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://github.com/push-pull-code/PhishGuard",
    "https://www.amazon.in/gp/cart/view.html",
    "https://docs.python.org/3/library/asyncio.html",
    "https://retail.onlinesbi.sbi/retail/login.htm",
    "https://accounts.google.com/signin/v2/identifier",
    "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login",
    "http://paypa1-secure-login.tk/verify",
    "http://0xc0a80101/secure/login.php",
    "http://dhl-parcel-redelivery.buzz/tracking?id=8823412",
    "http://steamcommunlty.com/tradeoffer/new/?partner=123",
]


def summarise(samples: list[float]) -> dict:
    ordered = sorted(samples)

    def pct(p: float) -> float:
        idx = min(int(round((p / 100) * (len(ordered) - 1))), len(ordered) - 1)
        return round(ordered[idx], 2)

    return {
        "n": len(samples),
        "mean_ms": round(statistics.fmean(samples), 2),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
    }


async def run(with_network: bool) -> dict:
    model, order, threshold = load_model()
    if model is None:
        print("[!] ml/model.pkl not found - run `python ml/train.py` first")
        return {}
    print(f"[*] Model loaded, {len(order)} features, threshold {threshold:.2f}")

    results: dict = {"threshold": threshold, "features": len(order)}

    # -- offline ------------------------------------------------------------ #
    print(f"\n[*] Offline pipeline, {len(URLS)} URLs ...")
    offline = []
    for url in URLS:
        started = time.perf_counter()
        await perform_scan(url, model=model, feature_order=order,
                           threshold=threshold)
        offline.append((time.perf_counter() - started) * 1000)
    results["offline"] = summarise(offline)
    print(f"    mean {results['offline']['mean_ms']}ms  "
          f"p50 {results['offline']['p50_ms']}ms  p95 {results['offline']['p95_ms']}ms")

    # -- cached ------------------------------------------------------------- #
    # The server's own cache, exercised the way routes/scan.py exercises it.
    print(f"\n[*] Cache hits, {len(URLS)} URLs ...")
    cache = LRUCache(maxsize=256, ttl_seconds=3600)
    for url in URLS:
        await cache.set(url, {"cached": True})
    cached = []
    for url in URLS * 20:
        started = time.perf_counter()
        await cache.get(url)
        cached.append((time.perf_counter() - started) * 1000)
    results["cached"] = summarise(cached)
    print(f"    mean {results['cached']['mean_ms']}ms  "
          f"p95 {results['cached']['p95_ms']}ms")

    # -- cold, with network -------------------------------------------------- #
    if with_network:
        sources = configured_enrichment()
        if not sources:
            raise ValueError("Set ENABLED_ENRICHMENT to select sources for the network benchmark.")
        print(f"\n[*] Cold scans with live lookups, {len(URLS)} URLs ...")
        print("    (WHOIS is commonly blocked on cloud hosts; a degraded lookup")
        print("     still counts, because that is what a user would get.)")
        cold = []
        for index, url in enumerate(URLS, 1):
            started = time.perf_counter()
            payload = await perform_scan(url, model=model, feature_order=order,
                                         enrichment=sources, threshold=threshold)
            elapsed = (time.perf_counter() - started) * 1000
            cold.append(elapsed)
            available = payload["final"].get("sources_available") or []
            print(f"    {elapsed:>8.0f} ms  {len(available)} source(s)  case {index}")
        results["cold_with_network"] = summarise(cold)
        print(f"    mean {results['cold_with_network']['mean_ms']}ms  "
              f"p50 {results['cold_with_network']['p50_ms']}ms  "
              f"p95 {results['cold_with_network']['p95_ms']}ms")

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure scan latency")
    parser.add_argument("--network", action="store_true",
                        help="Include the sources selected in ENABLED_ENRICHMENT")
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH,
                        help="Write the benchmark results here")
    args = parser.parse_args()

    results = asyncio.run(run(args.network))
    if not results:
        sys.exit(1)

    results["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    results["network_included"] = args.network
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    print(f"\n[+] Written to {args.output}")


if __name__ == "__main__":
    main()
