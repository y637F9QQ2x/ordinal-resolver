"""Exception types raised by the core package."""

from __future__ import annotations

from typing import Optional

__all__ = ["OrdinalResolverError", "ParseError"]


class OrdinalResolverError(Exception):
    """Base class of every exception raised on purpose by this package."""


class ParseError(OrdinalResolverError):
    """Input is malformed, truncated, oversized or otherwise unusable.

    Every parser in :mod:`ordinal_resolver.core` reports bad input with this
    exception only; low-level errors (``IndexError``, ``struct.error``,
    ``RecursionError``, ``UnicodeDecodeError``, ``zlib.error`` ...) never escape.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        if offset is None:
            super().__init__(message)
        else:
            super().__init__(f"{message} (offset {offset:#x})")
