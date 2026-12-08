"""ProbeTransportManager tests."""

from __future__ import annotations

import asyncio
from threading import Event

import pytest

from honeypot_auditor.transport import (
    ProbeTransportManager,
    get_transport_manager,
    reset_transport_manager,
)


def test_transport_limits_concurrency():
    started = 0
    peak = 0
    lock = asyncio.Lock()

    async def slow_probe():
        nonlocal started, peak
        async with lock:
            started += 1
            peak = max(peak, started)
        await asyncio.sleep(0.05)
        async with lock:
            started -= 1
        return "ok"

    async def run_all():
        mgr = ProbeTransportManager(max_concurrent_sockets=2)
        return await asyncio.gather(*[mgr.execute_probe(slow_probe()) for _ in range(6)])

    results = asyncio.run(run_all())
    assert results == ["ok"] * 6
    assert peak <= 2


def test_get_transport_manager_rebinds_across_asyncio_run():
    """Each asyncio.run() gets a fresh semaphore bound to that loop."""
    reset_transport_manager()
    seen: list[ProbeTransportManager] = []

    async def capture():
        mgr = get_transport_manager()
        seen.append(mgr)
        assert await mgr.run_sync(lambda: 7, jitter=False) == 7

    asyncio.run(capture())
    asyncio.run(capture())
    assert len(seen) == 2
    assert seen[0] is not seen[1]


def test_timed_out_worker_keeps_its_permit_until_exit():
    async def run():
        manager = ProbeTransportManager(1)
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        retry_started = Event()
        release = Event()

        def blocking_probe():
            loop.call_soon_threadsafe(started.set)
            return release.wait(5)

        def next_probe():
            retry_started.set()
            return "done"

        try:
            first = asyncio.create_task(manager.run_sync(blocking_probe, timeout=0.25))
            await asyncio.wait_for(started.wait(), timeout=2)
            with pytest.raises(TimeoutError):
                await first
            second = asyncio.create_task(manager.run_sync(next_probe))
            done, _ = await asyncio.wait({second}, timeout=0.05)
            assert not retry_started.is_set()
            assert not done
        finally:
            release.set()
        assert await asyncio.wait_for(second, timeout=2) == "done"

    asyncio.run(run())
