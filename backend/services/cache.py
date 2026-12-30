"""Server-side LRU cache and in-flight request coalescing.

Two distinct problems, often conflated:

* The **cache** stops us re-scanning a URL we scanned recently. It answers
  requests that arrive *after* a scan finished.
* **Coalescing** stops us running the same scan twice concurrently. It answers
  requests that arrive *while* a scan is still in flight. A cache alone does
  nothing here, because nothing has been written to it yet -- the classic
  cache-stampede. With ten tabs opening the same URL at once, the cache sees
  ten misses and fires ten WHOIS lookups; coalescing turns those into one
  lookup and nine awaiters.

Both are per-process. That is the right scope for a single-instance deployment
and the wrong scope behind a load balancer, where this would become Redis --
the interfaces here are deliberately small enough to swap.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Hashable


class LRUCache:
    """Bounded LRU cache with per-entry TTL.

    `OrderedDict.move_to_end` gives O(1) recency updates, so a hit costs the
    same whether the cache holds ten entries or ten thousand. Eviction pops from
    the cold end.
    """

    def __init__(self, maxsize: int = 1024, ttl_seconds: float = 3600.0) -> None:
        self.maxsize = maxsize
        self.ttl = ttl_seconds
        self._store: "OrderedDict[Hashable, tuple[float, Any]]" = OrderedDict()
        self._lock = asyncio.Lock()
        self.generation = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.expirations = 0

    async def get(self, key: Hashable) -> Any | None:
        async with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            expires_at, value = entry
            if time.monotonic() >= expires_at:
                # Lazy expiry: cheaper than a sweeper task, and an expired entry
                # costs nothing until someone asks for it.
                del self._store[key]
                self.expirations += 1
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return value

    async def set(self, key: Hashable, value: Any, *, generation: int | None = None) -> None:
        async with self._lock:
            if generation is not None and generation != self.generation:
                return
            self._store[key] = (time.monotonic() + self.ttl, value)
            self._store.move_to_end(key)
            while len(self._store) > self.maxsize:
                self._store.popitem(last=False)
                self.evictions += 1

    async def invalidate(self, key: Hashable) -> bool:
        async with self._lock:
            return self._store.pop(key, None) is not None

    async def clear(self) -> None:
        async with self._lock:
            self._store.clear()
            self.generation += 1

    @property
    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "size": len(self._store),
            "maxsize": self.maxsize,
            "ttl_seconds": self.ttl,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "evictions": self.evictions,
            "expirations": self.expirations,
        }


class ScanCapacityError(RuntimeError):
    """The number of distinct pending scans reached its configured capacity."""


class InFlightRegistry:
    """Coalesces concurrent identical requests onto one execution.

    The first caller for a key creates a task and registers it; later callers
    find the task and await the same future. Everyone gets the result (or the
    exception) of the single run.

    Each task removes its own entry on completion. A caller can disconnect
    while other callers still wait for the same scan.
    """

    def __init__(self, max_pending: int = 64) -> None:
        self._in_flight: dict[Hashable, asyncio.Task] = {}
        self._lock = asyncio.Lock()
        self._max_pending = max_pending
        self.coalesced = 0
        self.executed = 0

    async def run(self, key: Hashable, factory: Callable[[], Awaitable[Any]]) -> tuple[Any, bool]:
        """Return `(result, was_coalesced)`."""
        async with self._lock:
            existing = self._in_flight.get(key)
            if existing is not None:
                self.coalesced += 1
                task, coalesced = existing, True
            else:
                if len(self._in_flight) >= self._max_pending:
                    raise ScanCapacityError("Scan capacity reached")
                task = asyncio.create_task(self._run_owned(key, factory))
                task.add_done_callback(self._observe_completion)
                self._in_flight[key] = task
                self.executed += 1
                coalesced = False

        return await asyncio.shield(task), coalesced

    async def _run_owned(self, key: Hashable, factory: Callable[[], Awaitable[Any]]) -> Any:
        try:
            return await asyncio.wait_for(factory(), timeout=30.0)
        finally:
            async with self._lock:
                self._in_flight.pop(key, None)

    @staticmethod
    def _observe_completion(task: asyncio.Task) -> None:
        if not task.cancelled():
            task.exception()  # Retrieve failures even if every waiter disconnected.

    @property
    def stats(self) -> dict:
        total = self.executed + self.coalesced
        return {
            "in_flight": len(self._in_flight),
            "executed": self.executed,
            "coalesced": self.coalesced,
            "coalesce_rate": round(self.coalesced / total, 4) if total else 0.0,
        }


class LatencyRecorder:
    """Rolling latency window for the /metrics endpoint and the Streamlit demo."""

    def __init__(self, window: int = 500) -> None:
        self.window = window
        self._samples: list[float] = []

    def record(self, milliseconds: float) -> None:
        self._samples.append(milliseconds)
        if len(self._samples) > self.window:
            del self._samples[: len(self._samples) - self.window]

    def percentile(self, p: float) -> float:
        if not self._samples:
            return 0.0
        ordered = sorted(self._samples)
        idx = min(int(round((p / 100.0) * (len(ordered) - 1))), len(ordered) - 1)
        return ordered[idx]

    @property
    def stats(self) -> dict:
        if not self._samples:
            return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
        return {
            "count": len(self._samples),
            "mean_ms": round(sum(self._samples) / len(self._samples), 2),
            "p50_ms": round(self.percentile(50), 2),
            "p95_ms": round(self.percentile(95), 2),
            "p99_ms": round(self.percentile(99), 2),
        }
