"""Execution strategies for parallel or deterministic sequential file processing."""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol, TypeVar, runtime_checkable

T = TypeVar("T")
R = TypeVar("R")


@runtime_checkable
class ExecutionStrategy(Protocol):
    """Strategy interface for mapping per-file operations over a sequence of items."""

    @property
    def name(self) -> str:
        """Canonical executor name."""
        ...

    def map(self, fn: Callable[[T], R], items: Sequence[T]) -> list[R]:
        """Execute `fn` on each item in `items` and return results in input order."""
        ...


class SequentialExecutor:
    """Deterministic single-threaded executor."""

    @property
    def name(self) -> str:
        return "sequential"

    def map(self, fn: Callable[[T], R], items: Sequence[T]) -> list[R]:
        return [fn(item) for item in items]


class ParallelThreadExecutor:
    """Multi-threaded executor using ThreadPoolExecutor.

    Ideal for AES-256-GCM encryption/decryption because OpenSSL's C implementation
    releases the Python GIL during cryptographic operations and file I/O.
    """

    def __init__(self, max_workers: int | None = None) -> None:
        if max_workers is not None and max_workers < 1:
            raise ValueError("max_workers must be >= 1.")
        self._max_workers = max_workers or min(32, (os.cpu_count() or 1) + 4)

    @property
    def name(self) -> str:
        return "parallel-thread"

    @property
    def max_workers(self) -> int:
        return self._max_workers

    def map(self, fn: Callable[[T], R], items: Sequence[T]) -> list[R]:
        if len(items) <= 1 or self._max_workers == 1:
            return [fn(item) for item in items]

        pool = ThreadPoolExecutor(max_workers=min(self._max_workers, len(items)))
        try:
            futures = [pool.submit(fn, item) for item in items]
            results: list[R] = []
            for future in futures:
                results.append(future.result())
            return results
        except BaseException:
            pool.shutdown(wait=True, cancel_futures=True)
            raise
        else:
            pool.shutdown(wait=True)
