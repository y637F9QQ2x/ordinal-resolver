"""Name ordinal-only exports of a DLL from its program database (PDB).

* :func:`read_codeview` -- the CodeView (RSDS) record of a PE image: PDB name, GUID and age.
* :class:`Msf` / :func:`read_pdb` -- an MSF 7.00 program database: GUID, age
  and the ``S_PUB32`` public symbols translated to RVAs (including OMAP
  translation for images optimised after linking).
* :func:`read_pdb_identity` -- only the GUID and ages, from the stream headers.
* :func:`name_ordinal_only_exports` -- for each export without a name, the
  public symbol(s) at its address.  One symbol names the export; several
  (identical-code folding) become *candidates*.

Every read is bounds-checked; malformed input raises
:class:`~ordinal_resolver.core.errors.ParseError` only.  Only the symbol-record
and OMAP streams are read whole; headers are read as ranges of their streams,
and the number of public symbols and OMAP entries is capped.
"""

from __future__ import annotations

import array
import bisect
import struct
import sys
import uuid
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from .byte_reader import ByteReader, BytesLike
from .errors import ParseError
from .import_lib import undecorate_c_name
from .names import is_valid_symbol_name
from .ordinal_map import MAX_CANDIDATES, MAX_ORDINAL, MAX_TEXT_FIELD, MapTable
from .pe_exports import ExportDirectory, _AddressSpace, parse_pe_headers

__all__ = [
    "CodeView",
    "MAX_OMAP_ENTRIES",
    "MAX_PDB_BYTES",
    "MAX_PUBLICS",
    "MSF7_MAGIC",
    "Msf",
    "PdbInfo",
    "PublicSymbol",
    "S_PUB32",
    "group_publics",
    "name_ordinal_only_exports",
    "pdb_matches",
    "read_codeview",
    "read_pdb",
    "read_pdb_identity",
    "read_pdb_publics",
    "table_with_pdb",
]

MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
S_PUB32 = 0x110E
MAX_STREAMS = 1 << 20
#: Largest program database read (the biggest public PDBs of system DLLs are far smaller).
MAX_PDB_BYTES = 1 << 30
#: Most public symbols read from one program database.
MAX_PUBLICS = 1 << 21
#: Most OMAP (address map) entries read from one program database.
MAX_OMAP_ENTRIES = 1 << 24
_DEBUG_TYPE_CODEVIEW = 2
_DEBUG_ENTRY_SIZE = 28
_MAX_DEBUG_ENTRIES = 64
_MAX_PUBLIC_NAME = 8192
#: Longest PDB path read from a CodeView record (a longer, unterminated name is cut).
_MAX_PDB_NAME = 4096
_BLOCK_SIZES = (512, 1024, 2048, 4096, 8192, 16384, 32768)
_INFO_HEADER_SIZE = 28
_DBI_HEADER_SIZE = 64
#: The part of the DBI optional debug header that is used: its first 11 stream indexes.
_DEBUG_HEADER_SIZE = 22
_SECTION_HEADER_SIZE = 40
#: Section headers that a public symbol's 16-bit segment number can reach.
_MAX_SECTION_BYTES = 0xFFFF * _SECTION_HEADER_SIZE
#: Symbol records read between two calls of ``should_stop``.
_STOP_INTERVAL = 1 << 16


def _guarded(function):  # type: ignore[no-untyped-def]
    """Turn any low-level failure of a reader into ParseError (defence in depth)."""
    def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
        try:
            return function(*args, **kwargs)
        except ParseError:
            raise
        except (IndexError, KeyError, ValueError, OverflowError, struct.error, RecursionError, MemoryError) as exc:
            raise ParseError(f"internal error while reading a program database: {type(exc).__name__}: {exc}") from exc
    wrapper.__name__ = function.__name__
    wrapper.__doc__ = function.__doc__
    return wrapper


def _u32_array(raw: BytesLike) -> Sequence[int]:
    """The little-endian u32 values of ``raw`` as a compact array (4 bytes each, not one int object each)."""
    count = len(raw) // 4
    table = array.array("I")
    if table.itemsize != 4:  # pragma: no cover - a C int has 32 bits on every platform Binary Ninja supports
        return struct.unpack(f"<{count}I", bytes(raw[: 4 * count]))
    table.frombytes(memoryview(raw)[: 4 * count])
    if sys.byteorder == "big":  # pragma: no cover - Binary Ninja runs on little-endian hosts
        table.byteswap()
    return table


@dataclass(frozen=True)
class CodeView:
    pdb_name: str
    guid: uuid.UUID
    age: int

    @property
    def signature(self) -> str:
        """Symbol-server key: GUID (32 hex digits, upper case) followed by the age in hex."""
        return f"{self.guid.hex.upper()}{self.age:X}"

    @property
    def pdb_basename(self) -> str:
        return self.pdb_name.replace("\\", "/").rsplit("/", 1)[-1]


@_guarded
def read_codeview(data: Union[BytesLike, ByteReader]) -> Optional[CodeView]:
    """The first RSDS CodeView record of a PE image (on-disk layout), or None."""
    reader = data if isinstance(data, ByteReader) else ByteReader(data)
    headers = parse_pe_headers(reader)
    if len(headers.data_directories) <= 6:
        return None
    rva, size = headers.data_directories[6]
    if not rva or size < _DEBUG_ENTRY_SIZE:
        return None
    count = min(size // _DEBUG_ENTRY_SIZE, _MAX_DEBUG_ENTRIES)
    space = _AddressSpace(reader, headers, "file")
    raw = space.read(rva, count * _DEBUG_ENTRY_SIZE, "debug directory")
    for offset in range(0, len(raw), _DEBUG_ENTRY_SIZE):
        (_chars, _stamp, _major, _minor, kind, data_size, _addr, pointer) = struct.unpack_from("<IIHHIIII", raw, offset)
        if kind != _DEBUG_TYPE_CODEVIEW or data_size < 24 or not reader.has(pointer, data_size):
            continue
        # Only the header and a path-sized name are needed, however large the record claims to be.
        record = reader.read(pointer, min(data_size, 24 + _MAX_PDB_NAME + 1), "CodeView record")
        if record[:4] != b"RSDS":
            continue
        guid = uuid.UUID(bytes_le=record[4:20])
        age = struct.unpack_from("<I", record, 20)[0]
        name = record[24:].split(b"\0", 1)[0].decode("utf-8", "replace")
        return CodeView(name, guid, age)
    return None


class Msf:
    """Minimal MSF 7.00 container reader.

    The stream directory is read when the container is opened; the block list
    of a stream stays in it and is decoded only when that stream, or a range
    of it (:meth:`read_range`), is read.
    """

    def __init__(self, data: BytesLike) -> None:
        self.reader = ByteReader(data)
        if self.reader.read(0, len(MSF7_MAGIC), "MSF superblock") != MSF7_MAGIC:
            raise ParseError("not an MSF 7.00 program database")
        (self.block_size, _fpm, self.block_count, directory_bytes, _unknown,
         block_map) = struct.unpack("<IIIIII", self.reader.read(32, 24, "MSF superblock"))
        if self.block_size not in _BLOCK_SIZES:
            raise ParseError(f"bad MSF block size {self.block_size}")
        directory_blocks = -(-directory_bytes // self.block_size)
        map_raw = self.reader.read(block_map * self.block_size, 4 * directory_blocks, "MSF block map")
        # Distinct in-file blocks: a directory larger than the file cannot be gathered.
        self._directory = ByteReader(self._gather(_u32_array(map_raw), directory_bytes))
        stream_count = self._directory.u32(0, "MSF stream directory")
        if stream_count > MAX_STREAMS:
            raise ParseError("too many MSF streams")
        self._sizes = _u32_array(self._directory.read(4, 4 * stream_count, "stream sizes"))
        #: Where each stream's block list starts in the directory.
        self._lists = array.array("Q")
        file_size = len(self.reader)
        position = 4 + 4 * stream_count
        for size in self._sizes:
            if size == 0xFFFFFFFF:
                size = 0
            if size > file_size:
                raise ParseError(f"MSF stream of {size} bytes in a {file_size}-byte file")
            self._lists.append(position)
            position += 4 * -(-size // self.block_size)
        self._directory.require(0, position, "stream blocks")

    def _gather(self, blocks: Sequence[int], size: int) -> bytes:
        # A block may appear only once per stream: repeats would let a tiny file expand without
        # limit, while distinct in-file blocks keep every stream no larger than the input.
        seen = set()
        out = bytearray()
        for block in blocks:
            if block >= self.block_count:
                raise ParseError("MSF block index out of range")
            if block in seen:
                raise ParseError(f"MSF block {block} is used twice in one stream")
            seen.add(block)
            out += self.reader.read(block * self.block_size, self.block_size, "MSF block")
        del out[size:]
        return bytes(out)

    def stream_size(self, index: int) -> int:
        """Size of stream ``index`` in bytes (0 for a nil stream)."""
        if not 0 <= index < len(self._lists):
            raise ParseError(f"MSF stream {index} missing")
        size = self._sizes[index]
        return 0 if size == 0xFFFFFFFF else size

    def _block_list(self, index: int, first: int, count: int) -> Sequence[int]:
        start = self._lists[index] + 4 * first
        return _u32_array(self._directory.read(start, 4 * count, "stream blocks"))

    def stream(self, index: int) -> bytes:
        size = self.stream_size(index)
        return self._gather(self._block_list(index, 0, -(-size // self.block_size)), size)

    def read_range(self, index: int, offset: int, size: int, what: str = "MSF stream data") -> bytes:
        """``size`` bytes at ``offset`` of stream ``index``, gathered from the blocks that hold them only."""
        available = self.stream_size(index)
        if offset < 0 or size < 0 or offset + size > available:
            raise ParseError(f"truncated {what}: {size} byte(s) at offset {offset} needed, "
                             f"MSF stream {index} has {available}")
        if not size:
            return b""
        first = offset // self.block_size
        count = (offset + size - 1) // self.block_size - first + 1
        data = self._gather(self._block_list(index, first, count), count * self.block_size)
        start = offset - first * self.block_size
        return data[start:start + size]


@dataclass(frozen=True)
class PublicSymbol:
    name: str
    rva: int
    is_code: bool


@dataclass(frozen=True)
class PdbInfo:
    guid: uuid.UUID
    age: int  #: DBI age, which the CodeView record of a matching image repeats
    info_age: int  #: PDB info stream age (bumped when symbols are stripped)
    publics: Tuple[PublicSymbol, ...]
    #: Offset of the first malformed symbol record, where reading stopped (None: every record was read).
    #: The public symbols after it are not in ``publics``.
    truncated_at: Optional[int] = None


def _section_vas(raw: bytes) -> List[int]:
    return [struct.unpack_from("<I", raw, offset + 12)[0] for offset in range(0, len(raw) - len(raw) % 40, 40)]


def _section_stream_vas(msf: Msf, index: int) -> List[int]:
    """Virtual addresses of the section headers in stream ``index`` that a 16-bit segment number can reach."""
    size = min(msf.stream_size(index), _MAX_SECTION_BYTES)
    return _section_vas(msf.read_range(index, 0, size - size % _SECTION_HEADER_SIZE, "section headers"))


@dataclass(frozen=True)
class _Headers:
    guid: uuid.UUID
    dbi_age: int
    info_age: int
    symbol_records: int  #: stream index of the symbol records
    omap_from_source: int  #: stream index of the OMAP table, 0xFFFF for none
    section_headers: int
    original_section_headers: int


def _read_headers(msf: Msf) -> _Headers:
    """The PDB info stream and DBI headers, read as ranges of their streams (never whole streams)."""
    info = msf.read_range(1, 0, _INFO_HEADER_SIZE, "PDB info stream")
    info_age = struct.unpack_from("<I", info, 8)[0]
    guid = uuid.UUID(bytes_le=info[12:28])
    dbi = msf.read_range(3, 0, _DBI_HEADER_SIZE, "DBI header")
    dbi_age = struct.unpack_from("<I", dbi, 8)[0]
    symrec_index = struct.unpack_from("<H", dbi, 20)[0]
    (mod_size, contrib_size, map_size, source_size, server_size, _mfc, dbg_size,
     ec_size) = struct.unpack_from("<iiiiiIii", dbi, 24)
    if dbg_size < 0:
        raise ParseError(f"negative DBI optional debug header size {dbg_size}")
    dbg_offset = _DBI_HEADER_SIZE + mod_size + contrib_size + map_size + source_size + server_size + ec_size
    available = msf.stream_size(3)
    if dbg_offset < 0 or dbg_offset + dbg_size > available:
        raise ParseError(f"truncated DBI optional debug header: {dbg_size} byte(s) at offset {dbg_offset} needed, "
                         f"the DBI stream has {available}")
    # Only the first 11 stream indexes are used, however large the header claims to be.
    dbg = msf.read_range(3, dbg_offset, min(dbg_size, _DEBUG_HEADER_SIZE), "DBI optional debug header")
    slots = list(struct.unpack_from(f"<{len(dbg) // 2}H", dbg))
    slots += [0xFFFF] * (11 - len(slots))
    return _Headers(guid, dbi_age, info_age, symrec_index, slots[4], slots[5], slots[10])


@_guarded
def read_pdb_identity(data: BytesLike) -> Tuple[uuid.UUID, int, int]:
    """(GUID, DBI age, info-stream age) of a program database, from the stream headers only."""
    headers = _read_headers(Msf(data))
    return headers.guid, headers.dbi_age, headers.info_age


def _check_stop(should_stop: Optional[Callable[[], bool]]) -> None:
    if should_stop is not None and should_stop():
        raise ParseError("cancelled")


def _read_omap(msf: Msf, index: int) -> Tuple[Sequence[int], Sequence[int]]:
    """(source RVAs, target RVAs) of the OMAP table in stream ``index``, as compact arrays."""
    entries = msf.stream_size(index) // 8
    if entries > MAX_OMAP_ENTRIES:
        raise ParseError(f"OMAP table with {entries} entries (at most {MAX_OMAP_ENTRIES} are read)")
    raw = msf.stream(index)
    table = _u32_array(memoryview(raw)[: 8 * entries])
    del raw
    return table[0::2], table[1::2]


@_guarded
def read_pdb(data: BytesLike, *, should_stop: Optional[Callable[[], bool]] = None) -> PdbInfo:
    """GUID, ages and public symbols of an MSF 7.00 program database.

    ``should_stop`` is called before the symbol records are read and every
    65,536 records; when it returns True the read ends with
    ``ParseError("cancelled")``.
    """
    msf = Msf(data)
    headers = _read_headers(msf)
    omap: Optional[Tuple[Sequence[int], Sequence[int]]] = None
    if headers.omap_from_source != 0xFFFF:
        omap = _read_omap(msf, headers.omap_from_source)
        original = headers.original_section_headers
        sections = _section_stream_vas(msf, original if original != 0xFFFF else headers.section_headers)
    else:
        sections = _section_stream_vas(msf, headers.section_headers)

    def translate(rva: int) -> Optional[int]:
        if omap is None:
            return rva
        sources, targets = omap
        index = bisect.bisect_right(sources, rva) - 1
        if index < 0 or targets[index] == 0:
            return None
        return targets[index] + (rva - sources[index])

    _check_stop(should_stop)
    records = msf.stream(headers.symbol_records)
    reader = ByteReader(records)
    publics: List[PublicSymbol] = []
    position = 0
    seen = 0
    truncated_at: Optional[int] = None
    while position + 4 <= len(records):
        seen += 1
        if seen % _STOP_INTERVAL == 0:
            _check_stop(should_stop)
        length, kind = struct.unpack_from("<HH", records, position)
        end = position + 2 + length
        if length < 2 or end > len(records):
            truncated_at = position  # the records after a malformed one cannot be found
            break
        # S_PUB32: flags, offset and segment (10 bytes), then the name and its NUL, all inside this record.
        room = end - (position + 14) - 1
        if kind == S_PUB32 and room >= 0:
            flags, offset, segment = struct.unpack_from("<IIH", records, position + 4)
            name = reader.cstring(position + 14, min(_MAX_PUBLIC_NAME, room), "public name").decode("utf-8", "replace")
            if 1 <= segment <= len(sections):
                rva = translate(sections[segment - 1] + offset)
                if rva is not None:
                    if len(publics) >= MAX_PUBLICS:
                        raise ParseError(f"too many public symbols (at most {MAX_PUBLICS} are read)")
                    publics.append(PublicSymbol(name, rva, bool(flags & 0x3)))
        position = end
    return PdbInfo(guid=headers.guid, age=headers.dbi_age, info_age=headers.info_age, publics=tuple(publics),
                   truncated_at=truncated_at)


def read_pdb_publics(data: BytesLike) -> Tuple[uuid.UUID, List[PublicSymbol]]:
    """(GUID, public symbols) of a program database."""
    info = read_pdb(data)
    return info.guid, list(info.publics)


def pdb_matches(codeview: CodeView, pdb: PdbInfo) -> bool:
    """True when ``pdb`` belongs to the image that ``codeview`` came from (same GUID and age)."""
    return codeview.guid == pdb.guid and codeview.age in (pdb.age, pdb.info_age)


def group_publics(publics: List[PublicSymbol], machine: int) -> Dict[int, List[str]]:
    """Undecorated public names per RVA, in symbol order, without duplicates."""
    # Dicts keep insertion order: the first occurrence of each name stays first, in constant time.
    by_rva: Dict[int, Dict[str, None]] = {}
    for symbol in publics:
        name = undecorate_c_name(symbol.name, machine)
        by_rva.setdefault(symbol.rva, {}).setdefault(name, None)
    return {rva: list(names) for rva, names in by_rva.items()}


def name_ordinal_only_exports(directory: ExportDirectory, publics: List[PublicSymbol],
                              over_cap: Optional[Dict[int, int]] = None,
                              ) -> Tuple[Dict[int, str], Dict[int, Tuple[str, ...]]]:
    """Names (and folded-code candidates) for the exports of ``directory`` that have no name.

    A public symbol counts only when no named export of the DLL carries it.
    Forwarders are skipped: they have no code in the DLL.  An ordinal with
    more than ``MAX_CANDIDATES`` folded symbols gets neither; when
    ``over_cap`` is given, it receives ``ordinal -> at least this many names``
    for each of them.
    """
    named = directory.names_by_ordinal()
    exported = set(named.values())
    by_rva = group_publics(publics, directory.machine)
    names: Dict[int, str] = {}
    candidates: Dict[int, Tuple[str, ...]] = {}
    found_by_rva: Dict[int, List[str]] = {}
    for entry in directory.entries:
        if (entry.name is not None or entry.ordinal in named or entry.is_forwarder or entry.ordinal in names
                or entry.ordinal > MAX_ORDINAL):  # Base + index above 65535: no import can use it
            continue
        found = found_by_rva.get(entry.rva)
        if found is None:
            found = []
            for name in by_rva.get(entry.rva, []):
                if name not in exported and is_valid_symbol_name(name):
                    found.append(name)
                    if len(found) > MAX_CANDIDATES:
                        break  # too many for either outcome below
            found_by_rva[entry.rva] = found
        if len(found) == 1:
            names[entry.ordinal] = found[0]
        elif 2 <= len(found) <= MAX_CANDIDATES:
            candidates[entry.ordinal] = tuple(found)
        elif len(found) > MAX_CANDIDATES and over_cap is not None:
            over_cap[entry.ordinal] = len(found)
    return names, candidates


def table_with_pdb(table: MapTable, directory: ExportDirectory, pdb: PdbInfo, source: str = "",
                   over_cap: Optional[Dict[int, int]] = None) -> MapTable:
    """``table`` (from the export directory) plus the ordinal-only exports the PDB names.

    ``over_cap``: see :func:`name_ordinal_only_exports`.
    """
    names, candidates = name_ordinal_only_exports(directory, list(pdb.publics), over_cap)
    entries = dict(table.ordinals)
    for ordinal, name in names.items():
        entries.setdefault(ordinal, name)
    folded = {o: c for o, c in candidates.items() if o not in entries}
    return MapTable(table.module, table.arch, tuple(sorted(entries.items())),
                    (source or table.source)[:MAX_TEXT_FIELD], tuple(sorted(folded.items())))
