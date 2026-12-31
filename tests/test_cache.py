"""LRU cache and in-flight coalescing.

Caching bugs are silent -- a broken cache still returns correct answers, just
slowly, or returns stale ones nobody notices. These tests assert the behaviour
that the /metrics counters claim.
"""

from __future__ import annotations

import asyncio

import pytest

from services.cache import InFlightRegistry, LatencyRecorder, LRUCache, ScanCapacityError


def run(coro):
    return asyncio.run(coro)


class TestLRUCache:
    def test_clear_prevents_an_earlier_scan_from_refilling_the_cache(self):
        async def scenario():
            cache = LRUCache()
            generation = cache.generation
            await cache.clear()
            await cache.set("url", "old", generation=generation)
            assert await cache.get("url") is None

        run(scenario())

    def test_set_then_get(self):
        async def scenario():
            cache = LRUCache(maxsize=4, ttl_seconds=60)
            await cache.set("a", {"v": 1})
            return await cache.get("a")
        assert run(scenario()) == {"v": 1}

    def test_miss_returns_none(self):
        assert run(LRUCache().get("nope")) is None

    def test_evicts_least_recently_used(self):
        async def scenario():
            cache = LRUCache(maxsize=3, ttl_seconds=60)
            for key in "abc":
                await cache.set(key, key)
            await cache.get("a")          # 'a' becomes most-recent, 'b' coldest
            await cache.set("d", "d")     # evicts 'b'
            return ([await cache.get(k) for k in "abcd"], cache.stats)

        values, stats = run(scenario())
        assert values[1] is None, "'b' should have been evicted"
        assert values[0] == "a" and values[2] == "c" and values[3] == "d"
        assert stats["evictions"] == 1
        assert stats["size"] == 3

    def test_respects_maxsize_under_churn(self):
        async def scenario():
            cache = LRUCache(maxsize=10, ttl_seconds=60)
            for i in range(200):
                await cache.set(f"k{i}", i)
            return cache.stats

        stats = run(scenario())
        assert stats["size"] == 10
        assert stats["evictions"] == 190

    def test_entries_expire(self):
        async def scenario():
            cache = LRUCache(maxsize=4, ttl_seconds=0.05)
            await cache.set("a", 1)
            await asyncio.sleep(0.08)
            value = await cache.get("a")
            return value, cache.stats

        value, stats = run(scenario())
        assert value is None
        assert stats["expirations"] == 1

    def test_hit_rate_accounting(self):
        async def scenario():
            cache = LRUCache(maxsize=4, ttl_seconds=60)
            await cache.set("a", 1)
            await cache.get("a")
            await cache.get("a")
            await cache.get("b")
            return cache.stats

        stats = run(scenario())
        assert stats["hits"] == 2 and stats["misses"] == 1
        assert stats["hit_rate"] == pytest.approx(2 / 3, abs=1e-3)

    def test_invalidate_and_clear(self):
        async def scenario():
            cache = LRUCache()
            await cache.set("a", 1)
            removed = await cache.invalidate("a")
            missing = await cache.invalidate("a")
            await cache.set("b", 2)
            await cache.clear()
            return removed, missing, await cache.get("b")

        removed, missing, after_clear = run(scenario())
        assert removed is True and missing is False and after_clear is None


class TestInFlightCoalescing:
    def test_queue_is_bounded_for_distinct_work(self):
        async def scenario():
            registry = InFlightRegistry(max_pending=1)
            started = asyncio.Event()
            finish = asyncio.Event()

            async def scan():
                started.set()
                await finish.wait()
                return "result"

            first = asyncio.create_task(registry.run("first", scan))
            await started.wait()
            with pytest.raises(ScanCapacityError):
                await registry.run("second", scan)
            finish.set()
            assert await first == ("result", False)

        run(scenario())

    def test_disconnected_waiter_does_not_drop_shared_task(self):
        async def scenario():
            registry = InFlightRegistry()
            started = asyncio.Event()
            finish = asyncio.Event()
            calls = []

            async def scan():
                calls.append(1)
                started.set()
                await finish.wait()
                return "result"

            first = asyncio.create_task(registry.run("url", scan))
            await started.wait()
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first

            second = asyncio.create_task(registry.run("url", scan))
            await asyncio.sleep(0)
            finish.set()
            assert await second == ("result", True)
            assert calls == [1]
            assert registry.stats["in_flight"] == 0

        run(scenario())

    def test_concurrent_identical_calls_execute_once(self):
        """The cache-stampede case: N callers, one execution."""
        calls = []

        async def scenario():
            registry = InFlightRegistry()

            async def slow():
                calls.append(1)
                await asyncio.sleep(0.05)
                return "result"

            results = await asyncio.gather(
                *(registry.run("same-key", slow) for _ in range(10)))
            return results, registry.stats

        results, stats = run(scenario())
        assert len(calls) == 1, f"expected 1 execution, got {len(calls)}"
        assert all(value == "result" for value, _ in results)
        assert stats["executed"] == 1
        assert stats["coalesced"] == 9

    def test_distinct_keys_run_independently(self):
        calls = []

        async def scenario():
            registry = InFlightRegistry()

            async def work():
                calls.append(1)
                await asyncio.sleep(0.01)
                return "x"

            await asyncio.gather(*(registry.run(f"key{i}", work) for i in range(5)))
            return registry.stats

        stats = run(scenario())
        assert len(calls) == 5
        assert stats["coalesced"] == 0

    def test_sequential_calls_do_not_coalesce(self):
        """Coalescing is only for concurrent calls; the cache handles the rest."""
        async def scenario():
            registry = InFlightRegistry()

            async def work():
                return "x"

            await registry.run("k", work)
            await registry.run("k", work)
            return registry.stats

        stats = run(scenario())
        assert stats["executed"] == 2 and stats["coalesced"] == 0

    def test_failure_does_not_wedge_the_key(self):
        """A rejected task left in the map would poison the key forever."""
        async def scenario():
            registry = InFlightRegistry()

            async def boom():
                raise ValueError("upstream failed")

            async def fine():
                return "recovered"

            with pytest.raises(ValueError):
                await registry.run("k", boom)
            return await registry.run("k", fine)

        value, coalesced = run(scenario())
        assert value == "recovered" and coalesced is False

    def test_registry_empties_after_completion(self):
        async def scenario():
            registry = InFlightRegistry()

            async def work():
                return 1

            await registry.run("k", work)
            return registry.stats["in_flight"]

        assert run(scenario()) == 0

    def test_all_awaiters_see_the_same_exception(self):
        async def scenario():
            registry = InFlightRegistry()

            async def boom():
                await asyncio.sleep(0.02)
                raise RuntimeError("nope")

            return await asyncio.gather(
                *(registry.run("k", boom) for _ in range(4)),
                return_exceptions=True)

        results = run(scenario())
        assert all(isinstance(r, RuntimeError) for r in results)


class TestLatencyRecorder:
    def test_percentiles(self):
        recorder = LatencyRecorder(window=100)
        for value in range(1, 101):
            recorder.record(float(value))
        stats = recorder.stats
        assert stats["count"] == 100
        assert stats["mean_ms"] == pytest.approx(50.5, abs=0.1)
        assert 49 <= stats["p50_ms"] <= 52
        assert 94 <= stats["p95_ms"] <= 96

    def test_window_is_bounded(self):
        recorder = LatencyRecorder(window=10)
        for value in range(100):
            recorder.record(float(value))
        assert recorder.stats["count"] == 10

    def test_empty_is_safe(self):
        assert LatencyRecorder().stats["count"] == 0
