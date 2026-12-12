"""PE/PE32+ export directory parser.

Only the pieces needed to enumerate exports are decoded: DOS header, PE
signature, COFF header, optional header (data directories) and the section
table, followed by the export directory, its three tables and any forwarder
strings.  Every read is bounds-checked; malformed input raises
:class:`~ordinal_resolver.core.errors.ParseError`.

Terminology used below:

* *EAT index* -- position in the export address table (0-based).
* *ordinal*   -- ``ordinal_base + EAT index``; this is the number an importer
  uses (``IMAGE_ORDINAL_FLAG | ordinal``).  The name-ordinal table holds
  unbiased EAT indexes, so names are attached to ``base + index`` rather than
  to the raw table value (the classic "biased ordinal" pitfall).
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Sequence, Tuple, Union

from .byte_reader import ByteReader, BytesLike
from .errors import ParseError

__all__ = [
    "ExportDirectory",
    "ExportEntry",
    "Forwarder",
    "MAX_DLL_NAME_LENGTH",
    "MAX_EXPORT_FUNCTIONS",
    "MAX_EXPORT_NAMES",
    "MAX_EXPORT_STRING_BYTES",
    "MAX_FORWARDER_LENGTH",
    "MAX_INPUT_SIZE",
    "MAX_NAME_LENGTH",
    "MAX_SECTIONS",
    "MAX_UNDECODABLE_BYTES",
    "MAX_WARNINGS",
    "PEHeaders",
    "SectionHeader",
    "machine_arch",
    "parse_export_directory",
    "parse_forwarder",
    "parse_pe_exports",
    "parse_pe_headers",
]

#: Inputs larger than this are rejected outright (no real DLL comes close).
MAX_INPUT_SIZE = 1 << 30
#: The Windows loader refuses images with more sections than this.
MAX_SECTIONS = 96
#: Name-ordinal entries are 16-bit, so no EAT index above 0xFFFF can carry a name.
MAX_EXPORT_FUNCTIONS = 0x10000
MAX_EXPORT_NAMES = 0x10000
#: MSVC limits decorated names to 4096 characters.
MAX_NAME_LENGTH = 4096
MAX_DLL_NAME_LENGTH = 1024
MAX_FORWARDER_LENGTH = MAX_DLL_NAME_LENGTH + 1 + MAX_NAME_LENGTH
#: Further warnings are summarised in one final line.
MAX_WARNINGS = 64
#: Raw bytes of the distinct export names and forwarder strings read from one image (the largest
#: real DLLs hold a few MiB).
MAX_EXPORT_STRING_BYTES = 32 * 1024 * 1024
#: Of those, bytes in strings that are not valid UTF-8 (decoded with escapes, which is slow).
MAX_UNDECODABLE_BYTES = 1024 * 1024

_PE32 = 0x10B
_PE32_PLUS = 0x20B
_EXPORT_DIRECTORY_SIZE = 40
_SECTION_HEADER_SIZE = 40
_MAX_RVA = 1 << 32
_LAYOUTS = ("file", "image")

_MACHINE_ARCH = MappingProxyType({
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0xA641: "arm64",  # ARM64EC
    0xA64E: "arm64",  # ARM64X
    0x01C0: "arm",
    0x01C2: "arm",  # Thumb
    0x01C4: "arm",  # ARMNT
    0x0200: "ia64",
})


def machine_arch(machine: int) -> str:
    """Short architecture key for a COFF machine value ("" when unknown)."""
    return _MACHINE_ARCH.get(machine, "")


@dataclass(frozen=True)
class SectionHeader:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int


@dataclass(frozen=True)
class PEHeaders:
    machine: int
    is_pe32_plus: bool
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    data_directories: Tuple[Tuple[int, int], ...]
    sections: Tuple[SectionHeader, ...]
    warnings: Tuple[str, ...] = ()

    @property
    def arch(self) -> str:
        return machine_arch(self.machine)


@dataclass(frozen=True)
class ExportEntry:
    """One exported (ordinal, name) pair.

    An ordinal exported under several names yields one entry per name, in
    name-table order; an ordinal without a name yields one entry with
    ``name=None``.
    """

    name: Optional[str]
    ordinal: int
    rva: int
    is_forwarder: bool = False
    forwarder_name: Optional[str] = None


@dataclass(frozen=True)
class ExportDirectory:
    dll_name: Optional[str]
    ordinal_base: int
    number_of_functions: int
    number_of_names: int
    timestamp: int
    machine: int
    entries: Tuple[ExportEntry, ...]
    warnings: Tuple[str, ...] = ()
    present: bool = True

    @property
    def arch(self) -> str:
        return machine_arch(self.machine)

    def names_by_ordinal(self) -> Dict[int, str]:
        """First name of every named ordinal (name-table order breaks ties)."""
        result: Dict[int, str] = {}
        for entry in self.entries:
            if entry.name is not None and entry.ordinal not in result:
                result[entry.ordinal] = entry.name
        return result

    def entry_for_ordinal(self, ordinal: int) -> Optional[ExportEntry]:
        """First entry for ``ordinal`` (an importer's view), or None."""
        for entry in self.entries:
            if entry.ordinal == ordinal:
                return entry
        return None


@dataclass(frozen=True)
class Forwarder:
    """Target of a forwarded export: ``module.name`` or ``module.#ordinal``."""

    module: str
    name: Optional[str] = None
    ordinal: Optional[int] = None


class _Warnings:
    __slots__ = ("items", "dropped")

    def __init__(self, initial: Sequence[str] = ()) -> None:
        self.items: List[str] = []
        self.dropped = 0
        for item in initial:
            self.add(item)

    def add(self, message: str) -> None:
        if len(self.items) < MAX_WARNINGS:
            self.items.append(message)
        else:
            self.dropped += 1

    def freeze(self) -> Tuple[str, ...]:
        if self.dropped:
            return tuple(self.items) + (f"{self.dropped} further warning(s) suppressed",)
        return tuple(self.items)


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "backslashreplace")


class _StringBudget:
    """Decodes the export names and forwarder strings of one image within a byte budget.

    Callers decode each distinct RVA once; this object bounds the bytes those
    distinct strings may hold, and the share of them that needs the slow
    escaping decoder.
    """

    __slots__ = ("total", "undecodable")

    def __init__(self) -> None:
        self.total = 0
        self.undecodable = 0

    def decode(self, raw: bytes) -> str:
        self.total += len(raw)
        if self.total > MAX_EXPORT_STRING_BYTES:
            raise ParseError(f"export names and forwarders exceed {MAX_EXPORT_STRING_BYTES} bytes")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            self.undecodable += len(raw)
            if self.undecodable > MAX_UNDECODABLE_BYTES:
                raise ParseError(f"export names and forwarders hold more than {MAX_UNDECODABLE_BYTES} bytes "
                                 "that are not UTF-8") from None
            return raw.decode("utf-8", "backslashreplace")


def _reader(data: Union[BytesLike, ByteReader]) -> ByteReader:
    reader = data if isinstance(data, ByteReader) else ByteReader(data)
    if len(reader) > MAX_INPUT_SIZE:
        raise ParseError(f"input of {len(reader)} bytes exceeds the {MAX_INPUT_SIZE}-byte limit")
    return reader


def parse_pe_headers(data: Union[BytesLike, ByteReader]) -> PEHeaders:
    """Decode the headers needed to map RVAs (works on file and image layouts)."""
    r = _reader(data)
    warnings = _Warnings()
    if r.read(0, 2, "DOS header") != b"MZ":
        raise ParseError("missing MZ signature", 0)
    e_lfanew = r.u32(0x3C, "DOS header")
    if r.read(e_lfanew, 4, "PE signature") != b"PE\0\0":
        raise ParseError("missing PE signature", e_lfanew)
    coff = e_lfanew + 4
    machine = r.u16(coff, "COFF header")
    section_count = r.u16(coff + 2, "COFF header")
    optional_size = r.u16(coff + 16, "COFF header")
    opt = coff + 20
    magic = r.u16(opt, "optional header")
    if magic == _PE32:
        image_base = r.u32(opt + 28, "optional header")
        rva_count_offset, directories_offset = opt + 92, opt + 96
    elif magic == _PE32_PLUS:
        image_base = r.u64(opt + 24, "optional header")
        rva_count_offset, directories_offset = opt + 108, opt + 112
    else:
        raise ParseError(f"unsupported optional header magic {magic:#x}", opt)
    section_alignment = r.u32(opt + 32, "optional header")
    file_alignment = r.u32(opt + 36, "optional header")
    size_of_image = r.u32(opt + 56, "optional header")
    size_of_headers = r.u32(opt + 60, "optional header")
    rva_count = r.u32(rva_count_offset, "optional header")

    directories: List[Tuple[int, int]] = []
    for index in range(min(rva_count, 16)):
        offset = directories_offset + 8 * index
        if not r.has(offset, 8):
            warnings.add(f"data directory table truncated after {index} entries")
            break
        directories.append((r.u32(offset), r.u32(offset + 4)))

    if section_count > MAX_SECTIONS:
        warnings.add(f"{section_count} sections declared; only the first {MAX_SECTIONS} are used")
        section_count = MAX_SECTIONS
    sections: List[SectionHeader] = []
    table = opt + optional_size
    for index in range(section_count):
        offset = table + _SECTION_HEADER_SIZE * index
        if not r.has(offset, _SECTION_HEADER_SIZE):
            warnings.add(f"section table truncated after {index} of {section_count} entries")
            break
        sections.append(SectionHeader(
            name=_decode(r.read(offset, 8).split(b"\0", 1)[0]),
            virtual_size=r.u32(offset + 8),
            virtual_address=r.u32(offset + 12),
            raw_size=r.u32(offset + 16),
            raw_pointer=r.u32(offset + 20),
            characteristics=r.u32(offset + 36),
        ))
    return PEHeaders(
        machine=machine,
        is_pe32_plus=magic == _PE32_PLUS,
        image_base=image_base,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        data_directories=tuple(directories),
        sections=tuple(sections),
        warnings=warnings.freeze(),
    )


class _AddressSpace:
    """RVA -> bytes translation for an on-disk ("file") or mapped ("image") layout.

    File layout follows the loader: a section spans ``VirtualSize`` (or
    ``SizeOfRawData`` when that is zero) rounded up to ``SectionAlignment``;
    its first ``SizeOfRawData`` bytes come from the file (``PointerToRawData``
    rounded down to 512 when ``FileAlignment >= 512``) and the rest reads as
    zeros.  RVAs below ``SizeOfHeaders`` (and below the first section) map
    straight to file offsets.  Overlapping sections -- invalid for the loader --
    resolve to the first matching section in table order.
    """

    __slots__ = ("_reader", "_image", "_headers_end", "_regions", "_starts", "_table_order", "_overlap")

    def __init__(self, reader: ByteReader, headers: PEHeaders, layout: str) -> None:
        self._reader = reader
        self._image = layout == "image"
        size = len(reader)
        alignment = headers.section_alignment
        aligned = alignment > 0 and alignment & (alignment - 1) == 0
        regions: List[Tuple[int, int, int, int, int]] = []
        for index, section in enumerate(headers.sections):
            extent = section.virtual_size or section.raw_size
            if aligned:
                extent = (extent + alignment - 1) & ~(alignment - 1)
            start = section.virtual_address
            end = min(start + extent, _MAX_RVA)
            if end <= start:
                continue
            file_start = section.raw_pointer
            if headers.file_alignment >= 0x200:
                file_start &= ~0x1FF
            if section.raw_pointer == 0 or section.raw_size == 0 or file_start >= size:
                available = 0
            else:
                available = min(section.raw_size, size - file_start, end - start)
            regions.append((start, end, file_start, available, index))
        self._table_order = list(regions)
        regions.sort(key=lambda region: (region[0], region[4]))
        self._regions = regions
        self._starts = [region[0] for region in regions]
        self._overlap = any(regions[i + 1][0] < regions[i][1] for i in range(len(regions) - 1))
        headers_end = headers.size_of_headers or size
        if regions:
            headers_end = min(headers_end, regions[0][0])
        self._headers_end = min(headers_end, size)

    def _locate(self, rva: int) -> Optional[Tuple[int, int, int, int, int]]:
        if self._overlap:
            for region in self._table_order:
                if region[0] <= rva < region[1]:
                    return region
            return None
        index = bisect.bisect_right(self._starts, rva) - 1
        if index >= 0 and rva < self._regions[index][1]:
            return self._regions[index]
        return None

    def read(self, rva: int, size: int, what: str) -> bytes:
        if self._image:
            return self._reader.read(rva, size, what)
        region = self._locate(rva)
        if region is None:
            if rva + size <= self._headers_end:
                return self._reader.read(rva, size, what)
            if rva < self._headers_end:
                raise ParseError(f"{what} at RVA {rva:#x} runs past the end of the headers")
            raise ParseError(f"{what} at RVA {rva:#x} is outside every section")
        start, end, file_start, available, _index = region
        delta = rva - start
        if delta + size > end - start:
            raise ParseError(f"{what} at RVA {rva:#x} runs past the end of its section")
        if delta >= available:
            return bytes(size)
        take = min(size, available - delta)
        return self._reader.read(file_start + delta, take, what) + bytes(size - take)

    def cstring(self, rva: int, max_length: int, what: str) -> bytes:
        if self._image:
            return self._reader.cstring(rva, max_length, what)
        data = self._reader.data
        region = self._locate(rva)
        if region is None:
            if rva >= self._headers_end:
                raise ParseError(f"{what} at RVA {rva:#x} is outside every section")
            limit = min(self._headers_end, rva + max_length + 1)
            nul = data.find(b"\0", rva, limit)
            if nul < 0:
                raise ParseError(f"unterminated {what} at RVA {rva:#x}")
            return data[rva:nul]
        start, end, file_start, available, _index = region
        delta = rva - start
        if delta >= available:
            return b""  # zero-filled part of the section
        low = file_start + delta
        high = min(file_start + available, low + max_length + 1)
        nul = data.find(b"\0", low, high)
        if nul >= 0:
            return data[low:nul]
        if high - low > max_length:
            raise ParseError(f"{what} at RVA {rva:#x} is longer than {max_length} bytes")
        if start + available < end:
            return data[low:high]  # the zero fill after the raw data terminates it
        raise ParseError(f"unterminated {what} at RVA {rva:#x}")


def _u32_array(raw: bytes) -> Tuple[int, ...]:
    return struct.unpack(f"<{len(raw) // 4}I", raw[: len(raw) - len(raw) % 4])


def _u16_array(raw: bytes) -> Tuple[int, ...]:
    return struct.unpack(f"<{len(raw) // 2}H", raw[: len(raw) - len(raw) % 2])


def _empty_directory(machine: int, warnings: _Warnings) -> ExportDirectory:
    return ExportDirectory(None, 0, 0, 0, 0, machine, (), warnings.freeze(), present=False)


def _parse_export_directory(data: Union[BytesLike, ByteReader], layout: str) -> ExportDirectory:
    reader = _reader(data)
    headers = parse_pe_headers(reader)
    warnings = _Warnings(headers.warnings)
    if not headers.data_directories or headers.data_directories[0][0] == 0:
        return _empty_directory(headers.machine, warnings)
    export_rva, export_size = headers.data_directories[0]
    space = _AddressSpace(reader, headers, layout)
    raw = space.read(export_rva, _EXPORT_DIRECTORY_SIZE, "export directory")
    (_characteristics, timestamp, _major, _minor, name_rva, base, function_count, name_count, functions_rva,
     names_rva, name_ordinals_rva) = struct.unpack("<IIHHIIIIIII", raw)
    if function_count > MAX_EXPORT_FUNCTIONS:
        raise ParseError(f"NumberOfFunctions {function_count} exceeds {MAX_EXPORT_FUNCTIONS}")
    if name_count > MAX_EXPORT_NAMES:
        raise ParseError(f"NumberOfNames {name_count} exceeds {MAX_EXPORT_NAMES}")

    dll_name: Optional[str] = None
    if name_rva:
        try:
            dll_name = _decode(space.cstring(name_rva, MAX_DLL_NAME_LENGTH, "DLL name")) or None
        except ParseError as exc:
            warnings.add(f"DLL name unreadable: {exc}")

    functions: Tuple[int, ...] = ()
    if function_count:
        if functions_rva == 0:
            raise ParseError("export address table RVA is zero")
        functions = _u32_array(space.read(functions_rva, 4 * function_count, "export address table"))

    # Many pointers may share one string: decode each RVA once, within one budget for the image.
    strings = _StringBudget()
    name_cache: Dict[int, str] = {}
    forwarder_cache: Dict[int, Optional[str]] = {}
    names_by_index: Dict[int, List[str]] = {}
    if name_count:
        name_pointers: Tuple[int, ...] = ()
        name_indexes: Tuple[int, ...] = ()
        if names_rva == 0 or name_ordinals_rva == 0:
            warnings.add("name pointer or name ordinal table RVA is zero; names ignored")
        else:
            try:
                name_pointers = _u32_array(space.read(names_rva, 4 * name_count, "export name pointer table"))
                name_indexes = _u16_array(space.read(name_ordinals_rva, 2 * name_count, "export ordinal table"))
            except ParseError as exc:
                warnings.add(f"export name tables unreadable, names ignored: {exc}")
                name_pointers = name_indexes = ()
        for position, (pointer, index) in enumerate(zip(name_pointers, name_indexes)):
            if index >= function_count:
                warnings.add(f"name #{position} refers to EAT index {index} beyond NumberOfFunctions")
                continue
            decoded = name_cache.get(pointer)
            if decoded is None:
                try:
                    name = space.cstring(pointer, MAX_NAME_LENGTH, "export name")
                except ParseError as exc:
                    warnings.add(f"name #{position} unreadable: {exc}")
                    continue
                if not name:
                    warnings.add(f"name #{position} is empty")
                    continue
                decoded = name_cache[pointer] = strings.decode(name)
            names_by_index.setdefault(index, []).append(decoded)

    forward_end = export_rva + export_size
    entries: List[ExportEntry] = []
    for index, rva in enumerate(functions):
        names = names_by_index.get(index)
        if rva == 0 and not names:
            continue  # unused slot
        is_forwarder = rva != 0 and export_rva <= rva < forward_end
        forwarder: Optional[str] = None
        if is_forwarder:
            if rva in forwarder_cache:
                forwarder = forwarder_cache[rva]
            else:
                try:
                    raw_forwarder = space.cstring(rva, MAX_FORWARDER_LENGTH, "forwarder string")
                except ParseError as exc:
                    warnings.add(f"forwarder of ordinal {base + index} unreadable: {exc}")
                else:
                    forwarder = forwarder_cache[rva] = strings.decode(raw_forwarder) or None
        ordinal = base + index
        if names:
            entries.extend(ExportEntry(name, ordinal, rva, is_forwarder, forwarder) for name in names)
        else:
            entries.append(ExportEntry(None, ordinal, rva, is_forwarder, forwarder))
    return ExportDirectory(
        dll_name=dll_name,
        ordinal_base=base,
        number_of_functions=function_count,
        number_of_names=name_count,
        timestamp=timestamp,
        machine=headers.machine,
        entries=tuple(entries),
        warnings=warnings.freeze(),
    )


def parse_export_directory(data: Union[BytesLike, ByteReader], *, layout: str = "file") -> ExportDirectory:
    """Parse the export directory of a PE image.

    ``layout`` is ``"file"`` for an image as stored on disk or ``"image"`` for
    one already mapped at its RVAs (memory dump, loaded view).  A PE without an
    export directory yields an empty result with ``present=False``.
    """
    if layout not in _LAYOUTS:
        raise ValueError(f"layout must be one of {_LAYOUTS}, not {layout!r}")
    try:
        return _parse_export_directory(data, layout)
    except ParseError:
        raise
    except (IndexError, KeyError, ValueError, OverflowError, struct.error, RecursionError, MemoryError) as exc:
        # Defence in depth: never let a low-level error escape.  Tests assert this never triggers.
        raise ParseError(f"internal error while parsing exports: {type(exc).__name__}: {exc}") from exc


def parse_pe_exports(data: Union[BytesLike, ByteReader], *, layout: str = "file") -> List[ExportEntry]:
    """All exports of a PE image as :class:`ExportEntry` objects, in ordinal order."""
    return list(parse_export_directory(data, layout=layout).entries)


def parse_forwarder(text: Optional[str]) -> Optional[Forwarder]:
    """Split a forwarder string (``"NTDLL.RtlAllocateHeap"``, ``"WS2_32.#23"``).

    The module is everything before the last dot, as the loader resolves it.
    Returns None for strings that are not of that form.
    """
    if not text or len(text) > MAX_FORWARDER_LENGTH:
        return None
    module, dot, target = text.rpartition(".")
    if not dot or not module or not target:
        return None
    if target.startswith("#"):
        digits = target[1:]
        if not digits or len(digits) > 5 or not all("0" <= ch <= "9" for ch in digits):
            return None
        value = int(digits)
        if value > 0xFFFF:
            return None
        return Forwarder(module, None, value)
    return Forwarder(module, target, None)
