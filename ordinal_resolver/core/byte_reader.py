"""Bounds-checked little-endian reads over an immutable byte buffer."""

from __future__ import annotations

from typing import Union

from .errors import ParseError

__all__ = ["ByteReader", "BytesLike"]

BytesLike = Union[bytes, bytearray, memoryview]


class ByteReader:
    """Read integers, byte ranges and NUL-terminated strings without ever over-reading.

    Every accessor validates the requested range first and raises
    :class:`~ordinal_resolver.core.errors.ParseError` when it does not lie
    completely inside the buffer, so callers never see ``IndexError`` or
    ``struct.error``.  The buffer is copied once into an immutable ``bytes``
    object, which makes a reader safe to share.
    """

    __slots__ = ("_data",)

    def __init__(self, data: BytesLike) -> None:
        if isinstance(data, bytes):
            self._data = data
        elif isinstance(data, (bytearray, memoryview)):
            self._data = bytes(data)
        else:
            raise TypeError(f"ByteReader needs bytes, bytearray or memoryview, not {type(data).__name__}")

    def __len__(self) -> int:
        return len(self._data)

    @property
    def data(self) -> bytes:
        return self._data

    def has(self, offset: int, size: int) -> bool:
        """True when ``size`` bytes starting at ``offset`` are inside the buffer."""
        return (
            isinstance(offset, int)
            and isinstance(size, int)
            and offset >= 0
            and size >= 0
            and offset + size <= len(self._data)
        )

    def require(self, offset: int, size: int, what: str = "data") -> None:
        if not self.has(offset, size):
            where = offset if isinstance(offset, int) and offset >= 0 else None
            raise ParseError(f"truncated {what}: {size} byte(s) needed, input is {len(self._data)} byte(s)", where)

    def read(self, offset: int, size: int, what: str = "data") -> bytes:
        self.require(offset, size, what)
        return self._data[offset:offset + size]

    def _uint(self, offset: int, size: int, what: str) -> int:
        self.require(offset, size, what)
        return int.from_bytes(self._data[offset:offset + size], "little")

    def u8(self, offset: int, what: str = "u8") -> int:
        return self._uint(offset, 1, what)

    def u16(self, offset: int, what: str = "u16") -> int:
        return self._uint(offset, 2, what)

    def u32(self, offset: int, what: str = "u32") -> int:
        return self._uint(offset, 4, what)

    def u64(self, offset: int, what: str = "u64") -> int:
        return self._uint(offset, 8, what)

    def cstring(self, offset: int, max_length: int, what: str = "string") -> bytes:
        """Bytes from ``offset`` up to, not including, the first NUL.

        The terminator must appear within ``max_length + 1`` bytes and before
        the end of the buffer; otherwise the string counts as unterminated.
        """
        if not isinstance(max_length, int) or max_length < 0:
            raise ValueError("max_length must be a non-negative int")
        self.require(offset, 1, what)
        end = min(len(self._data), offset + max_length + 1)
        nul = self._data.find(b"\0", offset, end)
        if nul < 0:
            if end - offset > max_length:
                raise ParseError(f"{what} longer than {max_length} bytes", offset)
            raise ParseError(f"unterminated {what}", offset)
        return self._data[offset:nul]
