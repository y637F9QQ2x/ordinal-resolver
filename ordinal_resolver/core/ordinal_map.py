"""Ordinal -> name maps.

* :class:`OrdinalMap` -- the lookup model: ``(module, ordinal) -> name`` with
  normalised module keys (``"WS2_32.dll"`` and ``"ws2_32"`` are the same key).
  Every entry remembers where it came from (its *origin*), merges can collect
  :class:`Conflict` records, and an ordinal may carry *candidates* instead of
  a name (identical-code folding: several functions share one address).
* :class:`MapTable` / :class:`MapDocument` -- the on-disk map format: tables of
  ``ordinal -> name`` per module and architecture, stored as JSON (optionally
  gzip-compressed).  ``arch`` is ``"any"`` for ordinals that hold on every
  architecture, or ``"x86"``/``"x64"``/... for architecture-specific ones;
  architecture-specific entries win over ``"any"`` entries.
* :func:`table_from_export_directory` / :func:`table_from_pe` -- maps derived
  from a DLL's own export table (named exports, plus ordinal-only exports
  forwarded by name, which are named after their target).
* :func:`load_bundled_maps` -- the maps shipped in ``core/data``.

Document layout (version 1)::

    {"format": "ordinal-resolver-map", "version": 1, "source": "...",
     "tables": [{"module": "ws2_32", "arch": "any", "source": "...",
                 "ordinals": {"19": "send", "23": "socket"},
                 "candidates": {"30": ["NameA", "NameB"]}}]}

``candidates`` is optional.  It lists, for ordinals that have no name in the
table, the names whose code the ordinal shares (identical-code folding).

Decoding is strict: wrong types, duplicate JSON keys, ordinals outside
0..65535, non-printable names, oversized input and over-deep nesting are all
rejected with :class:`~ordinal_resolver.core.errors.ParseError`.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from .byte_reader import BytesLike
from .errors import ParseError
from .names import (
    ARCH_KEYS,
    is_valid_symbol_name,
    normalize_arch,
    normalize_module_name,
)
from .pe_exports import ExportDirectory, Forwarder, machine_arch, parse_export_directory, parse_forwarder

__all__ = [
    "BUNDLED_SUFFIX",
    "Conflict",
    "DATA_DIR",
    "FORMAT",
    "FORMAT_VERSION",
    "MAX_CANDIDATES",
    "MAX_FILE_BYTES",
    "MAX_JSON_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_ORDINAL",
    "MAX_TABLES",
    "MAX_TOTAL_ENTRIES",
    "MapDocument",
    "MapTable",
    "OrdinalMap",
    "build_from_pe",
    "bundled_modules",
    "decode_document",
    "encode_document",
    "forwarder_names",
    "gunzip_limited",
    "load_bundled_document",
    "load_bundled_maps",
    "load_map_file",
    "ordinal_forwarders",
    "read_limited",
    "save_map_file",
    "table_from_export_directory",
    "table_from_pe",
]

FORMAT = "ordinal-resolver-map"
FORMAT_VERSION = 1
MAX_ORDINAL = 0xFFFF
#: Largest map file read from disk (compressed or not).
MAX_FILE_BYTES = 16 * 1024 * 1024
#: Largest JSON text accepted after decompression.
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_TABLES = 1024
MAX_TOTAL_ENTRIES = 2_000_000
#: The format nests five levels deep; anything deeper is rejected before json.loads runs.
MAX_JSON_DEPTH = 8
MAX_TEXT_FIELD = 4096
#: Most names listed for one folded ordinal.
MAX_CANDIDATES = 64

DATA_DIR = Path(__file__).resolve().parent / "data"
BUNDLED_SUFFIX = ".json.gz"

Key = Tuple[str, int]
_ARCH_ORDER = {arch: index for index, arch in enumerate(ARCH_KEYS)}
_JSON_SPECIAL = re.compile(r'[\[\]{}"\\]')


def _valid_ordinal(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ORDINAL


def _valid_candidates(names: Any) -> Optional[Tuple[str, ...]]:
    """``names`` as a tuple of 2..MAX_CANDIDATES distinct valid names (order kept), else None."""
    if not isinstance(names, (list, tuple)):
        return None
    unique: List[str] = []
    for name in names:
        if not is_valid_symbol_name(name):
            return None
        if name not in unique:
            unique.append(name)
    if not 2 <= len(unique) <= MAX_CANDIDATES:
        return None
    return tuple(unique)


@dataclass(frozen=True)
class Conflict:
    """Two sources name the same ``(module, ordinal)`` differently; ``kept`` is the name used."""

    module: str
    ordinal: int
    kept: str
    kept_origin: str
    other: str
    other_origin: str


class OrdinalMap(Mapping[Key, str]):
    """``(module, ordinal) -> name`` lookups with normalised module keys.

    Iteration order is sorted by key, so output derived from a map is
    deterministic regardless of insertion order.  Besides names, a map keeps
    the origin of every entry and *candidates* for ordinals whose code several
    names share (:meth:`candidates`); candidates are not part of the
    ``Mapping`` interface.
    """

    __slots__ = ("_entries", "_origins", "_candidates", "_counts")

    def __init__(self, entries: Union[Mapping[Key, str], Iterable[Tuple[Key, str]], None] = None,
                 *, origin: str = "") -> None:
        self._entries: Dict[Key, str] = {}
        self._origins: Dict[Key, str] = {}
        self._candidates: Dict[Key, Tuple[Tuple[str, ...], str]] = {}
        self._counts: Dict[str, int] = {}
        if entries is not None:
            items = entries.items() if isinstance(entries, Mapping) else entries
            for key, name in items:
                if not isinstance(key, tuple) or len(key) != 2:
                    raise ValueError(f"OrdinalMap keys are (module, ordinal) pairs, not {key!r}")
                self.add(key[0], key[1], name, overwrite=True, origin=origin)

    @staticmethod
    def _key(module: Any, ordinal: Any) -> Optional[Key]:
        if not _valid_ordinal(ordinal):
            return None
        normalized = normalize_module_name(module)
        return (normalized, ordinal) if normalized else None

    def _checked_key(self, module: Any, ordinal: Any) -> Key:
        key = self._key(module, ordinal)
        if key is None:
            raise ValueError(f"invalid module or ordinal: {module!r}, {ordinal!r}")
        return key

    def add(self, module: str, ordinal: int, name: str, *, overwrite: bool = False, origin: str = "") -> bool:
        """Store one entry; returns False when the key exists and ``overwrite`` is off."""
        key = self._checked_key(module, ordinal)
        if not is_valid_symbol_name(name):
            raise ValueError(f"invalid symbol name: {name!r}")
        if key in self._entries:
            if not overwrite:
                return False
        else:
            self._counts[key[0]] = self._counts.get(key[0], 0) + 1
        self._entries[key] = name
        self._origins[key] = str(origin)
        return True

    def add_candidates(self, module: str, ordinal: int, names: Sequence[str], *, overwrite: bool = False,
                       origin: str = "") -> bool:
        """Record the names that share one ordinal's code (2 to ``MAX_CANDIDATES`` distinct names).

        Returns False when candidates for the key exist and ``overwrite`` is off.
        """
        key = self._checked_key(module, ordinal)
        unique = _valid_candidates(names)
        if unique is None:
            raise ValueError(f"candidates need 2 to {MAX_CANDIDATES} distinct valid names, not {names!r}")
        if key in self._candidates and not overwrite:
            return False
        self._candidates[key] = (unique, str(origin))
        return True

    def update_from(self, other: Mapping[Key, str], *, overwrite: bool = False, origin: Optional[str] = None,
                    conflicts: Optional[List[Conflict]] = None) -> int:
        """Add every entry of ``other``; returns how many names were stored.

        Origins (and candidates) are taken over from ``other`` when it is an
        :class:`OrdinalMap`; ``origin`` replaces them.  When ``conflicts`` is a
        list, each entry of ``other`` that was not stored because this map
        already holds a *different* name for its key is appended to it.
        """
        source_map = other if isinstance(other, OrdinalMap) else None
        stored = 0
        for (module, ordinal), name in other.items():
            if origin is not None:
                entry_origin = origin
            elif source_map is not None:
                entry_origin = source_map.origin(module, ordinal)
            else:
                entry_origin = ""
            if self.add(module, ordinal, name, overwrite=overwrite, origin=entry_origin):
                stored += 1
            elif conflicts is not None:
                key = self._checked_key(module, ordinal)
                kept = self._entries[key]
                if kept != name:
                    conflicts.append(Conflict(key[0], key[1], kept, self._origins.get(key, ""), name, entry_origin))
        if source_map is not None:
            for (module, ordinal), names, candidate_origin in source_map.candidate_items():
                self.add_candidates(module, ordinal, names, overwrite=overwrite,
                                    origin=candidate_origin if origin is None else origin)
        return stored

    def merged(self, other: Mapping[Key, str], *, overwrite: bool = False) -> "OrdinalMap":
        result = self.copy()
        result.update_from(other, overwrite=overwrite)
        return result

    def copy(self) -> "OrdinalMap":
        result = OrdinalMap()
        result._entries = dict(self._entries)
        result._origins = dict(self._origins)
        result._candidates = dict(self._candidates)
        result._counts = dict(self._counts)
        return result

    def lookup(self, module: str, ordinal: int) -> Optional[str]:
        key = self._key(module, ordinal)
        return None if key is None else self._entries.get(key)

    def origin(self, module: str, ordinal: int) -> str:
        """Where the name of ``(module, ordinal)`` came from; "" when unknown or absent."""
        key = self._key(module, ordinal)
        return "" if key is None else self._origins.get(key, "")

    def candidates(self, module: str, ordinal: int) -> Tuple[str, ...]:
        """Names whose code ``(module, ordinal)`` shares; empty when none are recorded."""
        key = self._key(module, ordinal)
        found = None if key is None else self._candidates.get(key)
        return found[0] if found else ()

    def candidate_origin(self, module: str, ordinal: int) -> str:
        key = self._key(module, ordinal)
        found = None if key is None else self._candidates.get(key)
        return found[1] if found else ""

    def candidate_count(self) -> int:
        return len(self._candidates)

    def candidate_items(self) -> List[Tuple[Key, Tuple[str, ...], str]]:
        """``((module, ordinal), names, origin)`` for every ordinal with candidates, sorted by key."""
        return [(key, names, origin) for key, (names, origin) in sorted(self._candidates.items())]

    def subset(self, modules: Iterable[str]) -> "OrdinalMap":
        """A copy holding only the entries (and candidates) of ``modules``."""
        wanted = {normalize_module_name(m) for m in modules}
        result = OrdinalMap()
        for key, name in self._entries.items():
            if key[0] in wanted:
                result.add(key[0], key[1], name, origin=self._origins.get(key, ""))
        for key, (names, origin) in self._candidates.items():
            if key[0] in wanted:
                result._candidates[key] = (names, origin)
        return result

    def module_size(self, module: str) -> int:
        """How many named ordinals of ``module`` the map holds."""
        return self._counts.get(normalize_module_name(module), 0)

    def has_module(self, module: str) -> bool:
        """True when the map holds a name or candidates for any ordinal of ``module``."""
        wanted = normalize_module_name(module)
        if not wanted:
            return False
        return bool(self._counts.get(wanted)) or any(key[0] == wanted for key in self._candidates)

    def modules(self) -> List[str]:
        return sorted({module for module, _ordinal in self._entries})

    def ordinals(self, module: str) -> Dict[int, str]:
        wanted = normalize_module_name(module)
        return {ordinal: name for (mod, ordinal), name in sorted(self._entries.items()) if mod == wanted}

    def __getitem__(self, key: Key) -> str:
        if isinstance(key, tuple) and len(key) == 2:
            normalized = self._key(key[0], key[1])
            if normalized is not None and normalized in self._entries:
                return self._entries[normalized]
        raise KeyError(key)

    def __iter__(self) -> Iterator[Key]:
        return iter(sorted(self._entries))

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"OrdinalMap({len(self._entries)} entries, modules={self.modules()})"


@dataclass(frozen=True)
class MapTable:
    """``ordinal -> name`` for one module on one architecture ("any" = all).

    ``candidates`` holds, for ordinals without a name, the names whose code
    the ordinal shares.
    """

    module: str
    arch: str
    ordinals: Tuple[Tuple[int, str], ...]
    source: str = ""
    candidates: Tuple[Tuple[int, Tuple[str, ...]], ...] = ()

    @classmethod
    def create(cls, module: str, arch: str, ordinals: Union[Mapping[int, str], Iterable[Tuple[int, str]]],
               source: str = "",
               candidates: Union[Mapping[int, Sequence[str]], Iterable[Tuple[int, Sequence[str]]], None] = None,
               ) -> "MapTable":
        """Validated, normalised table; raises ValueError for bad input."""
        normalized = normalize_module_name(module)
        if not normalized:
            raise ValueError(f"invalid module name: {module!r}")
        arch_key = normalize_arch(arch)
        if not arch_key:
            raise ValueError(f"invalid architecture: {arch!r}")
        if not isinstance(source, str) or len(source) > MAX_TEXT_FIELD:
            raise ValueError("source must be a string of at most 4096 characters")
        items = ordinals.items() if isinstance(ordinals, Mapping) else ordinals
        entries: Dict[int, str] = {}
        for ordinal, name in items:
            if not _valid_ordinal(ordinal):
                raise ValueError(f"invalid ordinal: {ordinal!r}")
            if not is_valid_symbol_name(name):
                raise ValueError(f"invalid symbol name for ordinal {ordinal}: {name!r}")
            if ordinal in entries and entries[ordinal] != name:
                raise ValueError(f"ordinal {ordinal} given twice with different names")
            entries[ordinal] = name
        folded: Dict[int, Tuple[str, ...]] = {}
        if candidates is not None:
            pairs = candidates.items() if isinstance(candidates, Mapping) else candidates
            for ordinal, names in pairs:
                if not _valid_ordinal(ordinal):
                    raise ValueError(f"invalid ordinal: {ordinal!r}")
                if ordinal in entries:
                    raise ValueError(f"ordinal {ordinal} has both a name and candidates")
                unique = _valid_candidates(names)
                if unique is None:
                    raise ValueError(f"candidates of ordinal {ordinal} need 2 to {MAX_CANDIDATES} distinct names")
                if ordinal in folded and folded[ordinal] != unique:
                    raise ValueError(f"candidates of ordinal {ordinal} given twice")
                folded[ordinal] = unique
        return cls(normalized, arch_key, tuple(sorted(entries.items())), source, tuple(sorted(folded.items())))

    def as_dict(self) -> Dict[int, str]:
        return dict(self.ordinals)

    def __len__(self) -> int:
        return len(self.ordinals)


def _table_key(table: MapTable) -> Tuple[str, int, str]:
    return (table.module, _ARCH_ORDER.get(table.arch, len(_ARCH_ORDER)), table.arch)


@dataclass(frozen=True)
class MapDocument:
    tables: Tuple[MapTable, ...] = ()
    source: str = ""

    @classmethod
    def create(cls, tables: Iterable[MapTable], source: str = "") -> "MapDocument":
        """Document with tables sorted by (module, arch); duplicate (module, arch) pairs raise ValueError."""
        ordered = sorted(tables, key=_table_key)
        seen = set()
        for table in ordered:
            if (table.module, table.arch) in seen:
                raise ValueError(f"duplicate table for {table.module}/{table.arch}")
            seen.add((table.module, table.arch))
        if not isinstance(source, str) or len(source) > MAX_TEXT_FIELD:
            raise ValueError("source must be a string of at most 4096 characters")
        return cls(tuple(ordered), source)

    def modules(self) -> List[str]:
        return sorted({table.module for table in self.tables})

    def arches(self, module: str) -> List[str]:
        wanted = normalize_module_name(module)
        return [table.arch for table in sorted(self.tables, key=_table_key) if table.module == wanted]

    def entry_count(self) -> int:
        return sum(len(table) for table in self.tables)

    def candidate_count(self) -> int:
        return sum(len(table.candidates) for table in self.tables)

    def ordinal_map(self, arch: str = "", modules: Optional[Iterable[str]] = None, *, origin: str = "") -> OrdinalMap:
        """Lookups for one architecture: its own tables first, then the "any" tables.

        An empty or unknown ``arch`` selects only the "any" tables.  Every
        entry gets ``origin`` as its origin.
        """
        arch_key = normalize_arch(arch) if arch else ""
        wanted = None if modules is None else {normalize_module_name(m) for m in modules}
        result = OrdinalMap()
        selected = sorted((t for t in self.tables if wanted is None or t.module in wanted), key=_table_key)
        specific = [t for t in selected if arch_key and arch_key != "any" and t.arch == arch_key]
        neutral = [t for t in selected if t.arch == "any"]
        for overwrite, tables in ((True, specific), (False, neutral)):
            for table in tables:
                for ordinal, name in table.ordinals:
                    result.add(table.module, ordinal, name, overwrite=overwrite, origin=origin)
        for overwrite, tables in ((True, specific), (False, neutral)):
            for table in tables:
                for ordinal, names in table.candidates:
                    result.add_candidates(table.module, ordinal, names, overwrite=overwrite, origin=origin)
        return result

    def merged(self, other: "MapDocument") -> "MapDocument":
        """Union of two documents; on conflicting entries this document wins."""
        combined: Dict[Tuple[str, str], Dict[int, str]] = {}
        folded: Dict[Tuple[str, str], Dict[int, Tuple[str, ...]]] = {}
        sources: Dict[Tuple[str, str], str] = {}
        for document in (other, self):
            for table in document.tables:
                key = (table.module, table.arch)
                combined.setdefault(key, {}).update(table.ordinals)
                folded.setdefault(key, {}).update(table.candidates)
                sources[key] = table.source or sources.get(key, "")
        tables = []
        for (module, arch), entries in combined.items():
            candidates = {o: n for o, n in folded[(module, arch)].items() if o not in entries}
            tables.append(MapTable(module, arch, tuple(sorted(entries.items())), sources[(module, arch)],
                                   tuple(sorted(candidates.items()))))
        return MapDocument.create(tables, self.source or other.source)


# ---------------------------------------------------------------------------------------------- encoding


def encode_document(document: MapDocument) -> bytes:
    """Deterministic UTF-8 JSON for ``document`` (one ordinal per line)."""
    payload: Dict[str, Any] = {"format": FORMAT, "version": FORMAT_VERSION}
    if document.source:
        payload["source"] = document.source
    tables = []
    for table in sorted(document.tables, key=_table_key):
        item: Dict[str, Any] = {"module": table.module, "arch": table.arch}
        if table.source:
            item["source"] = table.source
        item["ordinals"] = {str(ordinal): name for ordinal, name in table.ordinals}
        if table.candidates:
            item["candidates"] = {str(ordinal): list(names) for ordinal, names in table.candidates}
        tables.append(item)
    payload["tables"] = tables
    return (json.dumps(payload, ensure_ascii=False, indent=1) + "\n").encode("utf-8")


def compress(data: bytes) -> bytes:
    """gzip with a zero timestamp, so equal input always gives equal output."""
    return gzip.compress(data, compresslevel=9, mtime=0)


def gunzip_limited(data: bytes, limit: int = MAX_JSON_BYTES) -> bytes:
    """Inflate one gzip member, refusing to produce more than ``limit`` bytes."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = inflater.decompress(data, limit + 1)
        if len(out) <= limit and not inflater.unconsumed_tail:
            out += inflater.flush()
    except zlib.error as exc:
        raise ParseError(f"corrupt gzip data: {exc}") from None
    if len(out) > limit or inflater.unconsumed_tail:
        raise ParseError(f"decompressed map exceeds {limit} bytes")
    if not inflater.eof:
        raise ParseError("truncated gzip data")
    if inflater.unused_data:
        raise ParseError("unexpected data after the gzip stream")
    return out


def _check_json_depth(text: str, limit: int) -> None:
    depth = 0
    in_string = False
    skip_at = -1
    for match in _JSON_SPECIAL.finditer(text):
        position = match.start()
        if position == skip_at:
            continue
        char = match.group()
        if in_string:
            if char == "\\":
                skip_at = position + 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                raise ParseError(f"JSON nesting deeper than {limit} levels")
        elif char in "]}":
            depth -= 1


def _unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate JSON key {key[:64]!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ParseError(f"JSON constant {name} is not allowed")


def _text_field(container: Mapping[str, Any], key: str, where: str) -> str:
    value = container.get(key, "")
    if not isinstance(value, str) or len(value) > MAX_TEXT_FIELD:
        raise ParseError(f"{where}: {key!r} must be a string of at most {MAX_TEXT_FIELD} characters")
    return value


def _parse_ordinal_key(key: str, where: str) -> int:
    if not (1 <= len(key) <= 5) or not all("0" <= ch <= "9" for ch in key) or (len(key) > 1 and key[0] == "0"):
        raise ParseError(f"{where}: ordinal key {key[:16]!r} is not a decimal number without leading zeros")
    value = int(key)
    if value > MAX_ORDINAL:
        raise ParseError(f"{where}: ordinal {value} is above {MAX_ORDINAL}")
    return value


def _parse_candidates(value: Any, entries: Mapping[int, str], where: str) -> Dict[int, Tuple[str, ...]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ParseError(f"{where}: 'candidates' must be an object")
    if len(value) > MAX_ORDINAL + 1:
        raise ParseError(f"{where}: more than {MAX_ORDINAL + 1} candidate lists")
    result: Dict[int, Tuple[str, ...]] = {}
    for key, names in value.items():
        ordinal = _parse_ordinal_key(key, where)
        if ordinal in entries:
            raise ParseError(f"{where}: ordinal {ordinal} has both a name and candidates")
        unique = _valid_candidates(names)
        if unique is None or len(unique) != len(names):
            raise ParseError(f"{where}: candidates of ordinal {ordinal} must be 2 to {MAX_CANDIDATES} "
                             f"distinct valid names")
        result[ordinal] = unique
    return result


def _document_from_object(payload: Any) -> MapDocument:
    if not isinstance(payload, dict):
        raise ParseError("map document must be a JSON object")
    if payload.get("format") != FORMAT:
        raise ParseError(f"not an {FORMAT} document")
    version = payload.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != FORMAT_VERSION:
        raise ParseError(f"unsupported map version {version!r}")
    source = _text_field(payload, "source", "document")
    tables_value = payload.get("tables")
    if not isinstance(tables_value, list):
        raise ParseError("'tables' must be a list")
    if len(tables_value) > MAX_TABLES:
        raise ParseError(f"more than {MAX_TABLES} tables")
    tables: List[MapTable] = []
    seen = set()
    total = 0
    for index, item in enumerate(tables_value):
        where = f"table #{index}"
        if not isinstance(item, dict):
            raise ParseError(f"{where} must be an object")
        module_value = item.get("module")
        module = normalize_module_name(module_value)
        if not module:
            raise ParseError(f"{where}: invalid module name {str(module_value)[:64]!r}")
        arch_value = item.get("arch", "any")
        arch = normalize_arch(arch_value)
        if not arch:
            raise ParseError(f"{where}: unknown architecture {str(arch_value)[:32]!r}")
        if (module, arch) in seen:
            raise ParseError(f"{where}: second table for {module}/{arch}")
        seen.add((module, arch))
        table_source = _text_field(item, "source", where)
        ordinals_value = item.get("ordinals")
        if not isinstance(ordinals_value, dict):
            raise ParseError(f"{where}: 'ordinals' must be an object")
        if len(ordinals_value) > MAX_ORDINAL + 1:
            raise ParseError(f"{where}: more than {MAX_ORDINAL + 1} ordinals")
        candidates_value = item.get("candidates")
        total += len(ordinals_value) + (len(candidates_value) if isinstance(candidates_value, dict) else 0)
        if total > MAX_TOTAL_ENTRIES:
            raise ParseError(f"more than {MAX_TOTAL_ENTRIES} entries in total")
        entries: Dict[int, str] = {}
        for key, name in ordinals_value.items():
            ordinal = _parse_ordinal_key(key, where)
            if not is_valid_symbol_name(name):
                raise ParseError(f"{where}: invalid name for ordinal {ordinal}")
            entries[ordinal] = name
        folded = _parse_candidates(candidates_value, entries, where)
        tables.append(MapTable(module, arch, tuple(sorted(entries.items())), table_source,
                               tuple(sorted(folded.items()))))
    return MapDocument(tuple(sorted(tables, key=_table_key)), source)


def decode_document(data: BytesLike) -> MapDocument:
    """Parse a map document from JSON bytes, optionally gzip-compressed."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("decode_document needs bytes")
    raw = bytes(data)
    if raw[:2] == b"\x1f\x8b":
        raw = gunzip_limited(raw, MAX_JSON_BYTES)
    elif len(raw) > MAX_JSON_BYTES:
        raise ParseError(f"map exceeds {MAX_JSON_BYTES} bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError("map is not valid UTF-8") from None
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        payload = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"map is not valid JSON: {str(exc)[:200]}") from None
    return _document_from_object(payload)


# ---------------------------------------------------------------------------------------------- files


def read_limited(path: Union[str, "os.PathLike[str]"], limit: int = MAX_FILE_BYTES) -> bytes:
    """Read at most ``limit`` bytes of a file; ParseError when it is larger.  OSError propagates."""
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ParseError(f"{os.fspath(path)} is larger than {limit} bytes")
    return data


def load_map_file(path: Union[str, "os.PathLike[str]"]) -> MapDocument:
    return decode_document(read_limited(path, MAX_FILE_BYTES))


def save_map_file(path: Union[str, "os.PathLike[str]"], document: MapDocument,
                  *, compressed: Optional[bool] = None) -> int:
    """Write ``document`` atomically; gzip when ``compressed`` (default: path ends in ``.gz``)."""
    target = os.fspath(path)
    if compressed is None:
        compressed = target.lower().endswith(".gz")
    blob = encode_document(document)
    if compressed:
        blob = compress(blob)
    directory = os.path.dirname(os.path.abspath(target))
    handle, temporary = tempfile.mkstemp(prefix=".ordinal-map-", dir=directory)
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(blob)
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(blob)


# ---------------------------------------------------------------------------------------------- PE-derived maps


def forwarder_names(directory: ExportDirectory) -> Dict[int, str]:
    """Ordinal-only exports forwarded *by name*, named after their target (``USER32.AppendMenuW`` -> ``AppendMenuW``)."""
    named = directory.names_by_ordinal()
    result: Dict[int, str] = {}
    for entry in directory.entries:
        if entry.name is not None or entry.ordinal in named or not entry.is_forwarder:
            continue
        target = parse_forwarder(entry.forwarder_name)
        if target is not None and target.name and is_valid_symbol_name(target.name):
            result.setdefault(entry.ordinal, target.name)
    return result


def ordinal_forwarders(directory: ExportDirectory) -> Dict[int, Forwarder]:
    """Ordinal-only exports forwarded *by ordinal* (``WS2_32.#23``), which another map can name."""
    named = directory.names_by_ordinal()
    result: Dict[int, Forwarder] = {}
    for entry in directory.entries:
        if entry.name is not None or entry.ordinal in named or not entry.is_forwarder:
            continue
        target = parse_forwarder(entry.forwarder_name)
        if target is not None and target.ordinal is not None and normalize_module_name(target.module):
            result.setdefault(entry.ordinal, target)
    return result


def table_from_export_directory(directory: ExportDirectory, module_name: Optional[str] = None,
                                arch: Optional[str] = None, source: str = "", *,
                                forwarders: bool = True) -> MapTable:
    """Table of every named ordinal of ``directory`` (first name wins for aliases).

    With ``forwarders`` (the default), ordinal-only exports that are forwarded
    by name are named after the forwarder's target.  The module defaults to
    the export directory's own DLL name and the architecture to the PE machine
    ("any" when unknown).
    """
    module = normalize_module_name(module_name) if module_name else normalize_module_name(directory.dll_name)
    if not module:
        raise ParseError("module name unknown: pass one or use a PE whose export directory names the DLL")
    arch_key = normalize_arch(arch) if arch else (machine_arch(directory.machine) or "any")
    if arch_key not in ARCH_KEYS:
        arch_key = "any"
    entries = {ordinal: name for ordinal, name in directory.names_by_ordinal().items()
               if _valid_ordinal(ordinal) and is_valid_symbol_name(name)}
    if forwarders:
        for ordinal, name in forwarder_names(directory).items():
            if _valid_ordinal(ordinal):
                entries.setdefault(ordinal, name)
    return MapTable(module, arch_key, tuple(sorted(entries.items())), source[:MAX_TEXT_FIELD])


def table_from_pe(module_name: Optional[str], pe_data: BytesLike, *, layout: str = "file",
                  arch: Optional[str] = None, source: str = "", forwarders: bool = True) -> MapTable:
    return table_from_export_directory(parse_export_directory(pe_data, layout=layout), module_name, arch, source,
                                       forwarders=forwarders)


def build_from_pe(module_name: Optional[str], pe_data: BytesLike, *, layout: str = "file") -> Dict[Key, str]:
    """``{(module, ordinal): name}`` for every named export of a PE image.

    ``module_name`` may be a file name or path ("C:/Windows/System32/WS2_32.dll");
    when empty, the DLL name recorded in the export directory is used.
    """
    table = table_from_pe(module_name, pe_data, layout=layout, forwarders=False)
    return {(table.module, ordinal): name for ordinal, name in table.ordinals}


# ---------------------------------------------------------------------------------------------- bundled data


def bundled_modules(data_dir: Optional[Path] = None) -> List[str]:
    """Modules with a bundled map, sorted."""
    directory = Path(data_dir) if data_dir is not None else DATA_DIR
    try:
        names = [entry.name for entry in directory.iterdir() if entry.is_file()]
    except OSError:
        return []
    modules = []
    for name in names:
        if name.endswith(BUNDLED_SUFFIX):
            stem = name[: -len(BUNDLED_SUFFIX)]
            if stem and normalize_module_name(stem) == stem:
                modules.append(stem)
    return sorted(modules)


def load_bundled_document(module: str, data_dir: Optional[Path] = None) -> MapDocument:
    """The bundled document of one module; KeyError when there is none."""
    directory = Path(data_dir) if data_dir is not None else DATA_DIR
    normalized = normalize_module_name(module)
    if normalized not in bundled_modules(directory):
        raise KeyError(module)
    return load_map_file(directory / f"{normalized}{BUNDLED_SUFFIX}")


def load_bundled_maps(arch: str = "", modules: Optional[Iterable[str]] = None,
                      data_dir: Optional[Path] = None, *, origin: str = "bundled") -> OrdinalMap:
    """Bundled lookups for ``arch`` (see :meth:`MapDocument.ordinal_map`), optionally for some modules only."""
    available = bundled_modules(data_dir)
    if modules is None:
        selected: Sequence[str] = available
    else:
        wanted = {normalize_module_name(m) for m in modules}
        selected = [m for m in available if m in wanted]
    result = OrdinalMap()
    for module in selected:
        result.update_from(load_bundled_document(module, data_dir).ordinal_map(arch, origin=origin))
    return result
