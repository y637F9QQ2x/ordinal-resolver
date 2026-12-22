"""Ordinal maps from COFF import libraries (``.lib``) and module-definition files (``.def``).

Both are the build-time ground truth for imports by ordinal:

* An import library is a ``!<arch>`` archive.  Every import is a *short
  import object* (``IMPORT_OBJECT_HEADER``: ``Sig1 = 0``, ``Sig2 = 0xFFFF``,
  ``Version = 0``) followed by the symbol name and the DLL name.  When its
  name type is ``IMPORT_OBJECT_ORDINAL`` the linker imports it by number, so
  the ordinal is exactly the one a linked binary uses.  Long-format import
  objects (as written by MinGW's ``dlltool``) are not read.
* A module-definition file lists ``EXPORTS name @ordinal [NONAME]``; the
  ordinal is fixed by whoever builds the DLL.

Parsing is bounds-checked and strict: malformed input raises
:class:`~ordinal_resolver.core.errors.ParseError` and nothing else.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

from .byte_reader import ByteReader, BytesLike
from .errors import ParseError
from .names import is_valid_symbol_name, normalize_module_name
from .ordinal_map import MAX_ORDINAL, MAX_TEXT_FIELD, MapTable
from .pe_exports import machine_arch

__all__ = [
    "ARCHIVE_SIGNATURE",
    "MAX_DEF_LINES",
    "MAX_MEMBERS",
    "ShortImport",
    "def_table",
    "is_import_library",
    "iter_import_library",
    "ordinal_imports",
    "parse_def",
    "tables_from_import_library",
    "undecorate_c_name",
]

ARCHIVE_SIGNATURE = b"!<arch>\n"
_THIN_SIGNATURE = b"!<thin>\n"
_MEMBER_HEADER_SIZE = 60
_IMPORT_HEADER_SIZE = 20
#: Archives with more members than this are rejected (the Windows SDK's largest has about 60,000).
MAX_MEMBERS = 1 << 20
#: Longest symbol or DLL name read from an import object.
_MAX_IMPORT_STRING = 4096
#: Module-definition files with more lines than this are rejected.
MAX_DEF_LINES = 1_000_000

_I386 = 0x014C
_NAME_TYPE_ORDINAL = 0
#: ARM64EC objects (and their ARM64X hybrid twins) carry EC-mangled names and their own ordinals.  An
#: ARM64EC image is not an arm64 view, so these objects must not be merged into the arm64 tables.
_EC_MACHINES = (0xA641, 0xA64E)


@dataclass(frozen=True)
class ShortImport:
    """One short import object of an import library."""

    machine: int
    symbol: str
    dll: str
    ordinal_or_hint: int
    name_type: int  #: 0 ordinal, 1 name, 2 no-prefix, 3 undecorate, 4 export-as
    import_type: int  #: 0 code, 1 data, 2 const


def is_import_library(data: BytesLike) -> bool:
    """True when ``data`` starts like a COFF archive."""
    return bytes(data[:8]) == ARCHIVE_SIGNATURE


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _short_import(member: bytes, offset: int) -> Optional[ShortImport]:
    if len(member) < _IMPORT_HEADER_SIZE or member[:4] != b"\0\0\xff\xff":
        return None
    (_sig1, _sig2, version, machine, _stamp, data_size, ordinal, info) = struct.unpack_from("<HHHHIIHH", member, 0)
    if version != 0:
        return None  # an anonymous object (for example /GL bitcode), not an import
    if data_size > len(member) - _IMPORT_HEADER_SIZE:
        raise ParseError("import object strings run past the archive member", offset)
    # The first two NUL-separated strings, found in place: nothing proportional to the member is built.
    end = _IMPORT_HEADER_SIZE + data_size
    first = member.find(b"\0", _IMPORT_HEADER_SIZE, end)
    if first < 0:
        raise ParseError("import object lacks its symbol or DLL name", offset)
    second = member.find(b"\0", first + 1, end)
    if second < 0:
        second = end
    symbol, dll = member[_IMPORT_HEADER_SIZE:first], member[first + 1:second]
    if not symbol or not dll:
        raise ParseError("import object lacks its symbol or DLL name", offset)
    if len(symbol) > _MAX_IMPORT_STRING or len(dll) > _MAX_IMPORT_STRING:
        raise ParseError("import object name too long", offset)
    return ShortImport(machine, _decode(symbol), _decode(dll), ordinal, (info >> 2) & 7, info & 3)


def _iter_import_library(data: BytesLike) -> Iterator[ShortImport]:
    reader = data if isinstance(data, ByteReader) else ByteReader(data)
    signature = reader.read(0, 8, "archive signature") if len(reader) >= 8 else bytes(reader.data)
    if signature == _THIN_SIGNATURE:
        raise ParseError("thin archives (which only reference their members) are not supported")
    if signature != ARCHIVE_SIGNATURE:
        raise ParseError("not a COFF archive (import library)")
    position = 8
    members = 0
    size_of_data = len(reader)
    while position < size_of_data:
        if position + _MEMBER_HEADER_SIZE > size_of_data:
            if not reader.data[position:].strip(b"\n"):
                break  # trailing padding
            raise ParseError("truncated archive member header", position)
        members += 1
        if members > MAX_MEMBERS:
            raise ParseError(f"archive has more than {MAX_MEMBERS} members")
        header = reader.read(position, _MEMBER_HEADER_SIZE, "archive member header")
        if header[58:60] != b"`\n":
            raise ParseError("bad archive member header", position)
        size_field = header[48:58].strip()
        if not size_field or len(size_field) > 10 or not all(0x30 <= byte <= 0x39 for byte in size_field):
            raise ParseError("bad archive member size", position)
        size = int(size_field)
        body = position + _MEMBER_HEADER_SIZE
        member = reader.read(body, size, "archive member")
        found = _short_import(member, body)
        if found is not None:
            yield found
        position = body + size + (size & 1)


def iter_import_library(data: BytesLike) -> Iterator[ShortImport]:
    """Every short import object of a COFF import library, in archive order."""
    try:
        yield from _iter_import_library(data)
    except ParseError:
        raise
    except (IndexError, ValueError, OverflowError, struct.error, MemoryError) as exc:
        raise ParseError(f"internal error while reading the import library: {type(exc).__name__}: {exc}") from exc


def undecorate_c_name(name: str, machine: int) -> str:
    """Strip x86 C decorations (``_name``, ``_name@N``, ``@name@N``); C++ names are kept as they are."""
    if name.startswith("?"):
        return name
    if machine == _I386:
        if name.startswith("@"):
            body = name[1:]
            at = body.rfind("@")
            if at > 0 and body[at + 1:].isdigit():
                return body[:at]
            return name
        if name.startswith("_"):
            body = name[1:]
            at = body.rfind("@")
            if at > 0 and body[at + 1:].isdigit():
                return body[:at]
            return body
        return name
    at = name.rfind("@@")
    if at > 0 and name[at + 2:].isdigit():
        return name[:at]  # __vectorcall
    return name


def ordinal_imports(data: BytesLike) -> Dict[int, Dict[int, List[str]]]:
    """``{machine: {ordinal: [C name, ...]}}`` for every import-by-ordinal object of a library."""
    # Dicts keep insertion order: each name is listed once, in archive order, in constant time.
    found: Dict[int, Dict[int, Dict[str, None]]] = {}
    for entry in iter_import_library(data):
        if entry.name_type != _NAME_TYPE_ORDINAL:
            continue
        names = found.setdefault(entry.machine, {}).setdefault(entry.ordinal_or_hint, {})
        names.setdefault(undecorate_c_name(entry.symbol, entry.machine), None)
    return {machine: {ordinal: list(names) for ordinal, names in table.items()} for machine, table in found.items()}


def tables_from_import_library(data: BytesLike, source: str = "",
                               skipped: Optional[Dict[str, int]] = None) -> List[MapTable]:
    """One table per (DLL, architecture) of the import-by-ordinal objects of an import library.

    Umbrella libraries that cover several DLLs give several tables.  When the
    library lists more than one name for an ordinal, the first one is used.
    Objects for an unknown machine, and ARM64EC objects, are skipped; so are
    objects whose DLL name or symbol name is unusable.  When ``skipped`` is
    given, it receives ``reason -> number of import-by-ordinal objects skipped``.
    """
    def skip(reason: str) -> None:
        if skipped is not None:
            skipped[reason] = skipped.get(reason, 0) + 1

    grouped: Dict[Tuple[str, str], Dict[int, str]] = {}
    for entry in iter_import_library(data):
        if entry.name_type != _NAME_TYPE_ORDINAL or entry.ordinal_or_hint > MAX_ORDINAL:
            continue
        if entry.machine in _EC_MACHINES:
            skip("ARM64EC object")
            continue
        arch = machine_arch(entry.machine)
        module = normalize_module_name(entry.dll)
        name = undecorate_c_name(entry.symbol, entry.machine)
        if not arch:
            skip("unknown machine")
            continue
        if not module:
            skip("unusable DLL name")
            continue
        if not is_valid_symbol_name(name):
            skip("invalid symbol name")
            continue
        grouped.setdefault((module, arch), {}).setdefault(entry.ordinal_or_hint, name)
    return [MapTable(module, arch, tuple(sorted(entries.items())), source[:MAX_TEXT_FIELD])
            for (module, arch), entries in sorted(grouped.items())]


# ---------------------------------------------------------------------------------------------- .def files

_DEF_SECTIONS = frozenset({"LIBRARY", "NAME", "EXPORTS", "IMPORTS", "DESCRIPTION", "STACKSIZE", "HEAPSIZE",
                           "SECTIONS", "SEGMENTS", "STUB", "VERSION", "CODE", "DATA"})
_DEF_ATTRIBUTES = frozenset({"NONAME", "PRIVATE", "DATA", "CONSTANT"})
# As in LINK and LLVM, "@" inside a word belongs to the name ("closesocket@4", "@fast@8"); only an "@"
# that starts a word ("name @4", "name @ 4", or right after a quoted name) introduces the ordinal.
_DEF_ENTRY = re.compile(r'(?P<name>"[^"]+"|(?!@[\s0-9]|@$)[^\s=;"]+)'
                        r'(?:\s*==?\s*(?P<internal>"[^"]+"|[^\s;"]+))?'
                        r'(?:\s*@\s*(?P<ordinal>[0-9]{1,5}))?(?P<rest>.*)')
_STDCALL_NAME = re.compile(r"@?([^@?][^@]*)@[0-9]+")


def _unquote(text: str) -> str:
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text


def _def_export_name(name: str) -> str:
    """An x86 decorated .def name (``closesocket@4``, ``@fast@8``) as the DLL exports it."""
    match = _STDCALL_NAME.fullmatch(name)
    return match.group(1) if match else name


def _library_name(remainder: str) -> str:
    """The name of a LIBRARY or NAME statement; a quoted name may contain spaces."""
    if remainder.startswith('"'):
        end = remainder.find('"', 1)
        if end > 1:
            return remainder[1:end]
    return _unquote(remainder.split()[0])


def _def_text(data: BytesLike) -> str:
    raw = bytes(data)
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")  # .def files predate UTF-8; latin-1 decodes any byte


def parse_def(data: BytesLike) -> Tuple[str, Dict[int, str]]:
    """``(library name, {ordinal: exported name})`` of a module-definition file.

    Only exports with an explicit ``@ordinal`` are returned; the library name
    is "" when the file has no ``LIBRARY`` (or ``NAME``) statement.
    """
    text = _def_text(data)
    lines = text.splitlines()
    if len(lines) > MAX_DEF_LINES:
        raise ParseError(f"module-definition file has more than {MAX_DEF_LINES} lines")
    library = ""
    section = ""
    found: Dict[int, str] = {}
    saw_statement = False
    for number, raw_line in enumerate(lines, 1):
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        keyword, remainder = parts[0], (parts[1] if len(parts) > 1 else "")
        upper = keyword.upper()
        # Inside EXPORTS, "Version @3" or "Data = x" is an export that happens to share a keyword's name.
        exported_keyword = section == "EXPORTS" and remainder.startswith(("@", "="))
        if upper in _DEF_SECTIONS and not exported_keyword:
            saw_statement = True
            section = upper
            remainder = remainder.strip()
            if upper in ("LIBRARY", "NAME"):
                if remainder:
                    library = _library_name(remainder)
                continue
            if upper != "EXPORTS" or not remainder:
                continue
            line = remainder
        if section != "EXPORTS":
            if not saw_statement:
                raise ParseError(f"line {number}: not a module-definition statement")
            continue
        match = _DEF_ENTRY.fullmatch(line)
        if match is None:
            raise ParseError(f"line {number}: malformed EXPORTS entry")
        attributes = match.group("rest").split()
        for attribute in attributes:
            if attribute.upper() not in _DEF_ATTRIBUTES:
                raise ParseError(f"line {number}: unknown export attribute {attribute[:32]!r}")
        if match.group("ordinal") is None:
            continue
        ordinal = int(match.group("ordinal"))
        if not 1 <= ordinal <= MAX_ORDINAL:
            raise ParseError(f"line {number}: ordinal {ordinal} is outside 1..{MAX_ORDINAL}")
        name = _def_export_name(_unquote(match.group("name")))
        if not is_valid_symbol_name(name):
            raise ParseError(f"line {number}: invalid export name")
        if ordinal in found and found[ordinal] != name:
            raise ParseError(f"line {number}: ordinal {ordinal} is exported twice")
        found[ordinal] = name
    if not saw_statement:
        raise ParseError("not a module-definition file (no LIBRARY or EXPORTS statement)")
    return library, found


def def_table(data: BytesLike, fallback_module: str = "", source: str = "") -> MapTable:
    """The ``@ordinal`` exports of a module-definition file as an architecture-neutral table."""
    library, entries = parse_def(data)
    module = normalize_module_name(library) or normalize_module_name(fallback_module)
    if not module:
        raise ParseError("module-definition file names no LIBRARY and no fallback module was given")
    return MapTable(module, "any", tuple(sorted(entries.items())), source[:MAX_TEXT_FIELD])
