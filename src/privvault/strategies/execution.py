"""Execution strategies for parallel or deterministic sequential file processing."""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Protocol, TypeVar, cast, runtime_checkable

T = TypeVar("T")
R = TypeVar("R")


@runtime_checkable
class ExecutionStrategy(Protocol):
    """Strategy interface for mapping per-file operations over a sequence of items."""

    @property
    def name(self) -> str:
        """Canonical executor name."""
        ...

    def map(
        self,
        fn: Callable[[T], R],
        items: Sequence[T],
        *,
        cost_fn: Callable[[T], int] | None = None,
    ) -> list[R]:
        """Execute `fn` on each item in `items` and return results in input order."""
        ...


class SequentialExecutor:
    """Deterministic single-threaded executor."""

    __slots__ = ()

    @property
    def name(self) -> str:
        return "sequential"

    def map(
        self,
        fn: Callable[[T], R],
        items: Sequence[T],
        *,
        cost_fn: Callable[[T], int] | None = None,
    ) -> list[R]:
        return [fn(item) for item in items]


class ParallelThreadExecutor:
    """Bounded-window Farm task-parallel executor using ThreadPoolExecutor.

    Ideal for AES-256-GCM encryption/decryption because OpenSSL's C implementation
    releases the Python GIL during cryptographic operations and file I/O.

    Farm pattern properties:
    - **Bounded in-flight window** (`max_workers * 2` futures) applies backpressure
      so very large vaults (100k+ files) do not allocate unbounded `Future` queues.
    - **Longest Processing Time (LPT) scheduling** when `cost_fn` is provided starts
      the largest files first to minimize tail-latency stragglers.
    - **Order-preserving collector** returns results in exact original input order
      and cancels queued work immediately on the first worker exception.
    """

    __slots__ = ("_max_in_flight", "_max_workers")

    def __init__(
        self,
        max_workers: int | None = None,
        *,
        max_in_flight: int | None = None,
    ) -> None:
        if max_workers is not None and max_workers < 1:
            raise ValueError("max_workers must be >= 1.")
        if max_in_flight is not None and max_in_flight < 1:
            raise ValueError("max_in_flight must be >= 1.")
        self._max_workers = max_workers or min(32, (os.cpu_count() or 1) + 4)
        self._max_in_flight = max_in_flight or (self._max_workers * 2)

    @property
    def name(self) -> str:
        return "parallel-thread"

    @property
    def max_workers(self) -> int:
        return self._max_workers

    def map(
        self,
        fn: Callable[[T], R],
        items: Sequence[T],
        *,
        cost_fn: Callable[[T], int] | None = None,
    ) -> list[R]:
        n_items = len(items)
        if n_items <= 1 or self._max_workers == 1:
            return [fn(item) for item in items]

        # Emitter order: LPT (largest estimated cost first) when cost_fn is supplied.
        indices = list(range(n_items))
        if cost_fn is not None:
            indices.sort(key=lambda idx: cost_fn(items[idx]), reverse=True)

        results: list[R | None] = [None] * n_items
        window = max(self._max_workers, self._max_in_flight)
        pool = ThreadPoolExecutor(max_workers=min(self._max_workers, n_items))
        in_flight: dict[Future[R], int] = {}
        cursor = 0
        try:
            while cursor < n_items or in_flight:
                while cursor < n_items and len(in_flight) < window:
                    orig_idx = indices[cursor]
                    cursor += 1
                    in_flight[pool.submit(fn, items[orig_idx])] = orig_idx

                done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                for fut in done:
                    orig_idx = in_flight.pop(fut)
                    results[orig_idx] = fut.result()
        except BaseException:
            pool.shutdown(wait=True, cancel_futures=True)
            raise
        pool.shutdown(wait=True)
        return cast(list[R], results)


FarmExecutor = ParallelThreadExecutor
