"""Probe transport manager with concurrency and time budgets."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from contextvars import ContextVar, copy_context
from threading import local
from typing import TypeVar

from honeypot_auditor.settings import get_settings

T = TypeVar("T")
_manager_state = local()
_job_deadline: ContextVar[float | None] = ContextVar("probe_deadline", default=None)


def bounded_probe_timeout(timeout: float) -> float:
    """Limit socket I/O to the remaining worker budget when a job is active."""
    deadline = _job_deadline.get()
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("probe deadline exceeded")
    return min(timeout, remaining)


def _run_with_deadline(fn: Callable[[], T], deadline: float) -> T:
    if time.monotonic() >= deadline:
        raise TimeoutError("probe deadline exceeded before it started")
    token = _job_deadline.set(deadline)
    try:
        return fn()
    finally:
        _job_deadline.reset(token)


class ProbeTransportManager:
    """Limit in-flight probe jobs on one event loop."""

    def __init__(self, max_concurrent_sockets: int = 32) -> None:
        self.max_concurrent = max(1, max_concurrent_sockets)
        self._semaphore = asyncio.Semaphore(self.max_concurrent)

    async def execute_probe(self, probe_coro: Awaitable[T], *, timeout: float = 5.0) -> T:
        async with self._semaphore:
            return await asyncio.wait_for(probe_coro, timeout=timeout)

    async def run_sync(
        self,
        fn: Callable[[], T],
        *,
        timeout: float = 5.0,
        jitter: bool = True,
    ) -> T:
        if jitter:
            delay = _jitter_delay()
            if delay:
                time.sleep(delay)

        await self._semaphore.acquire()
        try:
            worker = asyncio.get_running_loop().run_in_executor(
                None, copy_context().run, _run_with_deadline, fn, time.monotonic() + timeout
            )
        except BaseException:
            self._semaphore.release()
            raise
        worker.add_done_callback(self._worker_finished)
        # Cancellation stops the wait. The worker keeps its permit until it exits.
        return await asyncio.wait_for(asyncio.shield(worker), timeout=timeout)

    def _worker_finished(self, worker: asyncio.Future) -> None:
        self._semaphore.release()
        if not worker.cancelled():
            worker.exception()  # Retrieve exceptions from workers whose callers already timed out.


def reset_transport_manager() -> None:
    """Drop the manager cache for the current thread."""
    _manager_state.__dict__.clear()


def get_transport_manager() -> ProbeTransportManager:
    loop = asyncio.get_running_loop()
    limit = get_settings().max_concurrent
    if getattr(_manager_state, "loop", None) is not loop:
        _manager_state.loop = loop
        _manager_state.managers = {}
    managers: dict[int, ProbeTransportManager] = _manager_state.managers
    if limit not in managers:
        managers[limit] = ProbeTransportManager(limit)
    return managers[limit]


def _jitter_delay() -> float:
    options = get_settings()
    if options.jitter_ms_range:
        lo, hi = options.jitter_ms_range
        return random.uniform(lo / 1000.0, hi / 1000.0)  # nosec B311
    if options.jitter_fraction > 0:
        return random.uniform(0, options.jitter_fraction * options.timeout_seconds)  # nosec B311
    return 0.0
