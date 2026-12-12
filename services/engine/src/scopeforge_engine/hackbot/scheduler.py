"""Parallel task scheduler with target-health awareness.

Adaptive concurrency (AIMD, TCP-style), per-host token-bucket rate limits,
jittered pacing for low-noise profiles, per-host circuit breakers, and
rolling health metrics. Execution itself is delegated to a caller-supplied
async executor, so the scheduler is transport-agnostic and unit-testable
offline. Low-noise here means: respect rate limits, back off on errors —
not evading detection or tampering with logs.
"""
from __future__ import annotations

import asyncio
import random
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional


@dataclass
class Task:
    id: str
    host: str
    payload: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskResult:
    task_id: str
    ok: bool
    value: Any = None
    error: str = ""
    latency_s: float = 0.0


class TokenBucket:
    def __init__(self, rate_per_s: float, burst: int = 4) -> None:
        self.rate = max(rate_per_s, 0.01)
        self.burst = burst
        self._tokens = float(burst)
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                self._tokens = min(self.burst, self._tokens + (now - self._updated) * self.rate)
                self._updated = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait = (1.0 - self._tokens) / self.rate
            await asyncio.sleep(min(wait, 5.0))


@dataclass
class HostHealth:
    samples: int = 0
    errors: int = 0
    latencies: deque = field(default_factory=lambda: deque(maxlen=50))
    consecutive_failures: int = 0
    circuit_open_until: float = 0.0

    @property
    def error_rate(self) -> float:
        return self.errors / self.samples if self.samples else 0.0

    @property
    def mean_latency(self) -> float:
        return sum(self.latencies) / len(self.latencies) if self.latencies else 0.0

    def state(self) -> str:
        if time.monotonic() < self.circuit_open_until:
            return "circuit_open"
        if self.samples >= 5 and self.error_rate > 0.5:
            return "degraded"
        if self.samples == 0:
            return "unknown"
        return "healthy"


class ParallelScheduler:
    """Runs tasks concurrently under adaptive limits + per-host pacing."""

    def __init__(self, max_concurrency: int = 4, rate_per_host_rps: float = 2.0,
                 jitter_s: tuple = (0.0, 0.0), timeout_s: float = 60.0,
                 circuit_threshold: int = 3, circuit_cooldown_s: float = 30.0) -> None:
        self.limit = max(1, max_concurrency)
        self._initial_limit = self.limit
        self.rate = rate_per_host_rps
        self.jitter = jitter_s
        self.timeout_s = timeout_s
        self.circuit_threshold = circuit_threshold
        self.circuit_cooldown_s = circuit_cooldown_s
        self.buckets: Dict[str, TokenBucket] = {}
        self.health: Dict[str, HostHealth] = {}

    def _bucket(self, host: str) -> TokenBucket:
        return self.buckets.setdefault(host, TokenBucket(self.rate))

    def _health(self, host: str) -> HostHealth:
        return self.health.setdefault(host, HostHealth())

    def _aimd_up(self) -> None:
        self.limit = min(16, self.limit + 1)

    def _aimd_down(self) -> None:
        self.limit = max(1, self.limit // 2)

    async def run(self, tasks: List[Task],
                  executor: Callable[[Task], Awaitable[Any]]) -> List[TaskResult]:
        sem = asyncio.Semaphore(self.limit)
        results: List[TaskResult] = []

        async def worker(t: Task) -> None:
            h = self._health(t.host)
            if time.monotonic() < h.circuit_open_until:
                results.append(TaskResult(t.id, False, error=f"circuit open for {t.host}"))
                return
            async with sem:
                await self._bucket(t.host).acquire()
                lo, hi = self.jitter
                if hi > lo > 0 or hi > 0:
                    await asyncio.sleep(random.uniform(lo, hi))
                started = time.monotonic()
                try:
                    value = await asyncio.wait_for(executor(t), timeout=self.timeout_s)
                    latency = time.monotonic() - started
                    h.samples += 1
                    h.latencies.append(latency)
                    h.consecutive_failures = 0
                    self._aimd_up()
                    results.append(TaskResult(t.id, True, value=value, latency_s=latency))
                except Exception as exc:  # executor errors feed health, never crash batch
                    latency = time.monotonic() - started
                    h.samples += 1
                    h.errors += 1
                    h.latencies.append(latency)
                    h.consecutive_failures += 1
                    self._aimd_down()
                    if h.consecutive_failures >= self.circuit_threshold:
                        h.circuit_open_until = time.monotonic() + self.circuit_cooldown_s
                    results.append(TaskResult(t.id, False, error=str(exc)[:300], latency_s=latency))

        await asyncio.gather(*(worker(t) for t in tasks))
        return results

    def health_report(self) -> Dict[str, Any]:
        return {host: {"state": h.state(), "samples": h.samples,
                       "error_rate": round(h.error_rate, 3),
                       "mean_latency_s": round(h.mean_latency, 3)}
                for host, h in self.health.items()}

    def current_limit(self) -> int:
        return self.limit

    def reset(self) -> None:
        self.limit = self._initial_limit
        self.buckets.clear()
        self.health.clear()
