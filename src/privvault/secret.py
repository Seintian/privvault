"""Secure secret byte container with explicit zeroization."""

from __future__ import annotations

import contextlib
import hmac
from types import TracebackType


class SecretBytes:
    """Context manager wrapping sensitive key material in a mutable bytearray.

    Explicitly overwrites its internal buffer with zero bytes on `zeroize()` or
    context-manager exit, and redacts its `repr`/`str` output so secrets never
    leak into logs or tracebacks.
    """

    __slots__ = ("_buf", "_zeroized")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._buf = bytearray(data)
        self._zeroized = False

    @property
    def is_zeroized(self) -> bool:
        """Return True if the underlying buffer has been zeroized."""
        return self._zeroized

    def expose(self) -> bytes:
        """Return an immutable bytes copy of the secret material.

        Raises `RuntimeError` if the secret has already been zeroized.
        """
        if self._zeroized:
            raise RuntimeError("Attempted to access SecretBytes after zeroization.")
        return bytes(self._buf)

    def view(self) -> memoryview:
        """Return a read-only memoryview over the underlying buffer.

        Raises `RuntimeError` if the secret has already been zeroized.
        """
        if self._zeroized:
            raise RuntimeError("Attempted to access SecretBytes after zeroization.")
        return memoryview(self._buf).toreadonly()

    def clone(self) -> SecretBytes:
        """Create an independent SecretBytes copy of this secret."""
        if self._zeroized:
            raise RuntimeError("Attempted to clone SecretBytes after zeroization.")
        return SecretBytes(self._buf)

    def zeroize(self) -> None:
        """Overwrite every byte of the internal buffer with zeros."""
        if not self._zeroized:
            for i in range(len(self._buf)):
                self._buf[i] = 0
            self._zeroized = True

    def constant_time_equals(self, other: SecretBytes | bytes | bytearray) -> bool:
        """Compare secret material in constant time."""
        if self._zeroized:
            raise RuntimeError("Attempted to compare SecretBytes after zeroization.")
        if isinstance(other, SecretBytes):
            if other._zeroized:
                raise RuntimeError("Attempted to compare SecretBytes after zeroization.")
            return hmac.compare_digest(self._buf, other._buf)
        return hmac.compare_digest(self._buf, other)

    def __len__(self) -> int:
        if self._zeroized:
            return 0
        return len(self._buf)

    def __bool__(self) -> bool:
        return not self._zeroized and len(self._buf) > 0

    def __repr__(self) -> str:
        if self._zeroized:
            return "SecretBytes(<zeroized>)"
        return f"SecretBytes(<redacted, {len(self._buf)} bytes>)"

    def __str__(self) -> str:
        return repr(self)

    def __enter__(self) -> SecretBytes:
        if self._zeroized:
            raise RuntimeError("Cannot enter context on already-zeroized SecretBytes.")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.zeroize()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.zeroize()
