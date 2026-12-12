"""PE/PE32+ import directory parser: which IAT slots import by ordinal.

Binary Ninja's PE loader puts a relocation on every IAT slot, so the view
reads the address of the extern symbol there, not the thunk the file holds.
The file's import tables say how each slot is imported: the import lookup
table (``OriginalFirstThunk``; the IAT itself when that is zero) holds
``IMAGE_ORDINAL_FLAG | ordinal`` for an import by ordinal and the RVA of a
hint/name entry otherwise.  Both the import directory and the delay-load
import directory are read.  Every read is bounds-checked; malformed input
raises :class:`~ordinal_resolver.core.errors.ParseError`, and damage limited
to one descriptor only adds a warning.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

from .byte_reader import ByteReader, BytesLike
from .errors import ParseError
from .pe_exports import MAX_DLL_NAME_LENGTH, MAX_WARNINGS, PEHeaders, _AddressSpace, _reader, parse_pe_headers

__all__ = [
    "ImportTable",
    "ImportThunk",
    "MAX_IMPORT_DESCRIPTORS",
    "MAX_THUNKS",
    "parse_import_table",
]

#: More import descriptors than this are not read (no real image comes close).
MAX_IMPORT_DESCRIPTORS = 0x4000
#: Thunks read over all descriptors together.
MAX_THUNKS = 0x40000

_IMPORT_DIRECTORY = 1
_DELAY_IMPORT_DIRECTORY = 13
_DESCRIPTOR_SIZE = 20
_DELAY_DESCRIPTOR_SIZE = 32
_DELAY_RVA_BASED = 1  #: dlattrRva: the delay descriptor holds RVAs (VC6 and older wrote VAs)


@dataclass(frozen=True)
class ImportThunk:
    """One IAT slot of an imported module."""

    module: str  #: the DLL name as the import table spells it ("WS2_32.dll")
    iat_rva: int  #: RVA of the IAT slot
    ordinal: Optional[int]  #: the ordinal for an import by ordinal, None for an import by name
    delayed: bool = False  #: the slot belongs to the delay-load import directory


@dataclass(frozen=True)
class ImportTable:
    machine: int
    image_base: int
    thunk_size: int  #: 4 (PE32) or 8 (PE32+)
    thunks: Tuple[ImportThunk, ...]
    warnings: Tuple[str, ...] = ()

    def by_rva(self) -> Dict[int, ImportThunk]:
        """IAT slot RVA -> thunk (the first descriptor wins when two claim the same slot)."""
        result: Dict[int, ImportThunk] = {}
        for thunk in self.thunks:
            result.setdefault(thunk.iat_rva, thunk)
        return result


class _State:
    __slots__ = ("thunks", "warnings", "dropped", "entries")

    def __init__(self, initial: Tuple[str, ...]) -> None:
        self.thunks: List[ImportThunk] = []
        self.warnings: List[str] = []
        self.dropped = 0
        #: Lookup-table entries read over all descriptors, rejected ones included (the work budget).
        self.entries = 0
        for item in initial:
            self.warn(item)

    def warn(self, message: str) -> None:
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(message)
        else:
            self.dropped += 1

    def frozen_warnings(self) -> Tuple[str, ...]:
        if self.dropped:
            return tuple(self.warnings) + (f"{self.dropped} further warning(s) suppressed",)
        return tuple(self.warnings)


def _thunk_ordinal(value: int, size: int) -> Optional[int]:
    """The ordinal of an import-by-ordinal thunk, or None (import by name)."""
    flag = 1 << (8 * size - 1)
    if not value & flag:
        return None
    rest = value & ~flag
    if rest > 0xFFFF:
        raise ParseError(f"ordinal thunk {value:#x} has reserved bits set")
    return rest


def _walk(space: _AddressSpace, state: _State, module: str, lookup_rva: int, iat_rva: int, size: int,
          delayed: bool) -> None:
    fmt = "<I" if size == 4 else "<Q"
    for index in range(MAX_THUNKS):
        if state.entries >= MAX_THUNKS:
            state.warn(f"more than {MAX_THUNKS} imported functions; the rest are not read")
            return
        value = struct.unpack(fmt, space.read(lookup_rva + size * index, size, f"{module} import lookup table"))[0]
        if value == 0:
            return
        # Every entry counts, also one rejected below, so a table of bad entries shared by
        # many descriptors cannot multiply the work.
        state.entries += 1
        try:
            ordinal = _thunk_ordinal(value, size)
        except ParseError as exc:
            state.warn(f"{module}: entry {index}: {exc}")
            continue
        state.thunks.append(ImportThunk(module, iat_rva + size * index, ordinal, delayed))
    else:
        state.warn(f"{module}: import lookup table not terminated within {MAX_THUNKS} entries")


def _module_name(space: _AddressSpace, rva: int) -> str:
    if not rva:
        raise ParseError("no imported DLL name")
    raw = space.cstring(rva, MAX_DLL_NAME_LENGTH, "imported DLL name")
    if not raw:
        raise ParseError("empty imported DLL name")
    return raw.decode("utf-8", "backslashreplace")


def _imports(space: _AddressSpace, headers: PEHeaders, state: _State, size: int) -> None:
    if len(headers.data_directories) <= _IMPORT_DIRECTORY:
        return
    directory_rva, _size = headers.data_directories[_IMPORT_DIRECTORY]
    if not directory_rva:
        return
    for index in range(MAX_IMPORT_DESCRIPTORS):
        raw = space.read(directory_rva + _DESCRIPTOR_SIZE * index, _DESCRIPTOR_SIZE, "import descriptor")
        original_first_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack("<IIIII", raw)
        if not any((original_first_thunk, name_rva, first_thunk)):
            return
        try:
            module = _module_name(space, name_rva)
            _walk(space, state, module, original_first_thunk or first_thunk, first_thunk, size, False)
        except ParseError as exc:
            state.warn(f"import descriptor {index}: {exc}")
    state.warn(f"more than {MAX_IMPORT_DESCRIPTORS} import descriptors; the rest are not read")


def _delay_imports(space: _AddressSpace, headers: PEHeaders, state: _State, size: int) -> None:
    if len(headers.data_directories) <= _DELAY_IMPORT_DIRECTORY:
        return
    directory_rva, _size = headers.data_directories[_DELAY_IMPORT_DIRECTORY]
    if not directory_rva:
        return
    for index in range(MAX_IMPORT_DESCRIPTORS):
        raw = space.read(directory_rva + _DELAY_DESCRIPTOR_SIZE * index, _DELAY_DESCRIPTOR_SIZE,
                         "delay-load descriptor")
        attributes, name, _handle, iat, names, _bound, _unload, _stamp = struct.unpack("<IIIIIIII", raw)
        if not name:
            return
        try:
            if not attributes & _DELAY_RVA_BASED:
                # Old-style descriptor: virtual addresses; RVAs are what the image needs.
                base = headers.image_base
                if min(name, iat, names) < base:
                    raise ParseError("old-style descriptor address below the image base")
                name, iat, names = name - base, iat - base, names - base
            if not iat or not names:
                raise ParseError("delay-load IAT or name table missing")
            _walk(space, state, _module_name(space, name), names, iat, size, True)
        except ParseError as exc:
            state.warn(f"delay-load descriptor {index}: {exc}")
    state.warn(f"more than {MAX_IMPORT_DESCRIPTORS} delay-load descriptors; the rest are not read")


def _parse_import_table(data: Union[BytesLike, ByteReader], layout: str) -> ImportTable:
    reader = _reader(data)
    headers = parse_pe_headers(reader)
    state = _State(headers.warnings)
    size = 8 if headers.is_pe32_plus else 4
    space = _AddressSpace(reader, headers, layout)
    for part in (_imports, _delay_imports):
        try:
            part(space, headers, state, size)
        except ParseError as exc:
            state.warn(f"{'imports' if part is _imports else 'delay-load imports'} unreadable: {exc}")
    return ImportTable(headers.machine, headers.image_base, size, tuple(state.thunks), state.frozen_warnings())


def parse_import_table(data: Union[BytesLike, ByteReader], *, layout: str = "file") -> ImportTable:
    """Every IAT slot of the import and delay-load import directories of a PE image.

    ``layout`` is ``"file"`` for an image as stored on disk or ``"image"`` for
    one mapped at its RVAs.  Only a damaged PE header raises; a damaged
    descriptor or table is skipped with a warning.
    """
    if layout not in ("file", "image"):
        raise ValueError(f"layout must be 'file' or 'image', not {layout!r}")
    try:
        return _parse_import_table(data, layout)
    except ParseError:
        raise
    except (IndexError, KeyError, ValueError, OverflowError, struct.error, RecursionError, MemoryError) as exc:
        # Defence in depth: never let a low-level error escape.  Tests assert this never triggers.
        raise ParseError(f"internal error while parsing imports: {type(exc).__name__}: {exc}") from exc
