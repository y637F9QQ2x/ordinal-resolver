"""Name ordinal-only exports of a DLL from its program database (PDB).

* :func:`read_codeview` -- the CodeView (RSDS) record of a PE image: PDB name, GUID and age.
* :class:`Msf` / :func:`read_pdb` -- an MSF 7.00 program database: GUID, age
  and the ``S_PUB32`` public symbols translated to RVAs (including OMAP
  translation for images optimised after linking).
* :func:`name_ordinal_only_exports` -- for each export without a name, the
  public symbol(s) at its address.  One symbol names the export; several
  (identical-code folding) become *candidates*.

Every read is bounds-checked; malformed input raises
:class:`~ordinal_resolver.core.errors.ParseError` only.
"""

from __future__ import annotations

import bisect
import struct
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

from .byte_reader import ByteReader, BytesLike
from .errors import ParseError
from .import_lib import undecorate_c_name
from .names import is_valid_symbol_name
from .ordinal_map import MAX_CANDIDATES, MAX_TEXT_FIELD, MapTable
from .pe_exports import ExportDirectory, _AddressSpace, parse_pe_headers

__all__ = [
    "CodeView",
    "MAX_PDB_BYTES",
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
    "read_pdb_publics",
    "table_with_pdb",
]

MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
S_PUB32 = 0x110E
MAX_STREAMS = 1 << 20
#: Largest program database read (the biggest public PDBs of system DLLs are far smaller).
MAX_PDB_BYTES = 1 << 30
_DEBUG_TYPE_CODEVIEW = 2
_DEBUG_ENTRY_SIZE = 28
_MAX_DEBUG_ENTRIES = 64
_MAX_PUBLIC_NAME = 8192
#: Longest PDB path read from a CodeView record (a longer, unterminated name is cut).
_MAX_PDB_NAME = 4096
_BLOCK_SIZES = (512, 1024, 2048, 4096, 8192, 16384, 32768)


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
    """Minimal MSF 7.00 container reader."""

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
        blocks = struct.unpack(f"<{directory_blocks}I", map_raw)
        directory = ByteReader(self._gather(blocks, directory_bytes))
        stream_count = directory.u32(0, "MSF stream directory")
        if stream_count > MAX_STREAMS:
            raise ParseError("too many MSF streams")
        sizes = struct.unpack(f"<{stream_count}I", directory.read(4, 4 * stream_count, "stream sizes"))
        self.streams: List[Tuple[int, Tuple[int, ...]]] = []
        position = 4 + 4 * stream_count
        for size in sizes:
            if size == 0xFFFFFFFF:
                size = 0
            count = -(-size // self.block_size)
            stream_blocks = struct.unpack(f"<{count}I", directory.read(position, 4 * count, "stream blocks"))
            position += 4 * count
            self.streams.append((size, stream_blocks))

    def _gather(self, blocks: Tuple[int, ...], size: int) -> bytes:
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

    def stream(self, index: int) -> bytes:
        if index >= len(self.streams):
            raise ParseError(f"MSF stream {index} missing")
        size, blocks = self.streams[index]
        return self._gather(blocks, size)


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


def _section_vas(raw: bytes) -> List[int]:
    return [struct.unpack_from("<I", raw, offset + 12)[0] for offset in range(0, len(raw) - len(raw) % 40, 40)]


@_guarded
def read_pdb(data: BytesLike) -> PdbInfo:
    """GUID, ages and public symbols of an MSF 7.00 program database."""
    msf = Msf(data)
    info = ByteReader(msf.stream(1))
    info_age = info.u32(8, "PDB info stream")
    guid = uuid.UUID(bytes_le=info.read(12, 16, "PDB info stream"))
    dbi = ByteReader(msf.stream(3))
    dbi_age = dbi.u32(8, "DBI header")
    symrec_index = dbi.u16(20, "DBI header")
    (mod_size, contrib_size, map_size, source_size, server_size, _mfc, dbg_size,
     ec_size) = struct.unpack("<iiiiiIii", dbi.read(24, 32, "DBI header"))
    dbg_offset = 64 + mod_size + contrib_size + map_size + source_size + server_size + ec_size
    dbg = dbi.read(dbg_offset, dbg_size, "DBI optional debug header")
    slots = list(struct.unpack(f"<{len(dbg) // 2}H", dbg[: len(dbg) - len(dbg) % 2]))
    slots += [0xFFFF] * (11 - len(slots))
    omap_from_src, section_hdr, section_hdr_orig = slots[4], slots[5], slots[10]
    omap: Optional[Tuple[List[int], List[int]]] = None
    if omap_from_src != 0xFFFF:
        raw = msf.stream(omap_from_src)
        trimmed = raw[: len(raw) - len(raw) % 8]
        pairs = struct.unpack(f"<{len(trimmed) // 4}I", trimmed)
        omap = (list(pairs[0::2]), list(pairs[1::2]))
        sections = _section_vas(msf.stream(section_hdr_orig if section_hdr_orig != 0xFFFF else section_hdr))
    else:
        sections = _section_vas(msf.stream(section_hdr))

    def translate(rva: int) -> Optional[int]:
        if omap is None:
            return rva
        sources, targets = omap
        index = bisect.bisect_right(sources, rva) - 1
        if index < 0 or targets[index] == 0:
            return None
        return targets[index] + (rva - sources[index])

    records = msf.stream(symrec_index)
    reader = ByteReader(records)
    publics: List[PublicSymbol] = []
    position = 0
    while position + 4 <= len(records):
        length, kind = struct.unpack_from("<HH", records, position)
        if length < 2:
            break
        if kind == S_PUB32:
            flags, offset, segment = struct.unpack("<IIH", reader.read(position + 4, 10, "S_PUB32"))
            name = reader.cstring(position + 14, _MAX_PUBLIC_NAME, "public name").decode("utf-8", "replace")
            if 1 <= segment <= len(sections):
                rva = translate(sections[segment - 1] + offset)
                if rva is not None:
                    publics.append(PublicSymbol(name, rva, bool(flags & 0x3)))
        position += 2 + length
    return PdbInfo(guid, dbi_age, info_age, tuple(publics))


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
                              ) -> Tuple[Dict[int, str], Dict[int, Tuple[str, ...]]]:
    """Names (and folded-code candidates) for the exports of ``directory`` that have no name.

    A public symbol counts only when no named export of the DLL carries it.
    Forwarders are skipped: they have no code in the DLL.
    """
    named = directory.names_by_ordinal()
    exported = set(named.values())
    by_rva = group_publics(publics, directory.machine)
    names: Dict[int, str] = {}
    candidates: Dict[int, Tuple[str, ...]] = {}
    found_by_rva: Dict[int, List[str]] = {}
    for entry in directory.entries:
        if entry.name is not None or entry.ordinal in named or entry.is_forwarder or entry.ordinal in names:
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
    return names, candidates


def table_with_pdb(table: MapTable, directory: ExportDirectory, pdb: PdbInfo, source: str = "") -> MapTable:
    """``table`` (from the export directory) plus the ordinal-only exports the PDB names."""
    names, candidates = name_ordinal_only_exports(directory, list(pdb.publics))
    entries = dict(table.ordinals)
    for ordinal, name in names.items():
        entries.setdefault(ordinal, name)
    folded = {o: c for o, c in candidates.items() if o not in entries}
    return MapTable(table.module, table.arch, tuple(sorted(entries.items())),
                    (source or table.source)[:MAX_TEXT_FIELD], tuple(sorted(folded.items())))
