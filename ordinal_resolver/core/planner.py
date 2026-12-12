"""Turn ordinal placeholder symbols plus ordinal maps into a list of renames.

The planner is pure: it never touches a binary.  Input symbols can be plain
names, ``(name, module_hint[, address])`` tuples, mappings with ``name`` /
``module`` / ``address`` keys, :class:`ImportSymbol` objects, or any object
with a ``name`` attribute.  Maps can be an :class:`OrdinalMap`, a flat
``{(module, ordinal): name}`` dict, a nested ``{module: {ordinal: name}}``
dict, or a list of those (earlier maps win).

Besides renames, a plan explains every placeholder it cannot resolve and,
when given a map of trusted names (``verify``), lists the imports by
ordinal whose *existing* name disagrees with that map.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .names import is_valid_symbol_name, loader_raw_name, normalize_module_name
from .ordinal_map import OrdinalMap
from .symbol_parser import parse_ordinal_symbol_ex

__all__ = [
    "FOLDED_FIRST",
    "FOLDED_MODES",
    "FOLDED_REPORT",
    "ImportSymbol",
    "Mismatch",
    "RenameAction",
    "RenamePlan",
    "Unresolved",
    "build_plan",
    "coerce_maps",
    "modules_of",
    "plan_renames",
]

#: Reasons recorded for placeholders that could not be renamed (``Unresolved.reason``).
REASON_NO_MODULE = "module unknown"
REASON_NO_MAP = "no map for the module"
REASON_NOT_IN_MAP = "ordinal missing from the map"
REASON_FOLDED = "identical code folding"
REASON_ORDINAL_MISMATCH = "name and recorded ordinal disagree"
REASON_BAD_NAME = "resulting name is not a valid symbol name"
#: Reasons a map, a DLL or an import library could fix.
FIXABLE_REASONS = (REASON_NO_MAP, REASON_NOT_IN_MAP)

#: How ordinals whose code several names share (identical-code folding) are handled.
FOLDED_REPORT = "report"  #: leave the placeholder and list the candidates
FOLDED_FIRST = "first"  #: rename after the first candidate and note the others
FOLDED_MODES = (FOLDED_REPORT, FOLDED_FIRST)

NOTE_MISMATCH = "replaces a name that disagrees with the ordinal maps"


@dataclass(frozen=True)
class ImportSymbol:
    """One import symbol as seen in a binary."""

    name: str
    address: int = 0
    module_hint: str = ""  #: library the import belongs to, if known (e.g. the symbol namespace)
    ordinal_hint: int = 0  #: ordinal recorded by the loader; 0 means unknown
    kind: str = ""  #: free-form symbol kind, carried into the action
    by_ordinal: bool = False  #: the import table confirms the import is made by ordinal ``ordinal_hint``


@dataclass(frozen=True)
class RenameAction:
    old_name: str
    new_name: str
    module: str
    ordinal: int
    address: int = 0
    kind: str = ""
    target: str = ""  #: the map's name for (module, ordinal); ``new_name`` adds the import prefix, if any
    origin: str = ""  #: which map, DLL or library supplied ``target``
    note: str = ""  #: extra information for the report (folded code, replaced name)

    @property
    def prefix(self) -> str:
        """The import decoration kept in front of the new name (``__imp_``, ``j_``, ...)."""
        if self.target and self.new_name.endswith(self.target):
            return self.new_name[: len(self.new_name) - len(self.target)]
        return ""


@dataclass(frozen=True)
class Unresolved:
    name: str
    module: str
    ordinal: int
    address: int
    reason: str
    detail: str = ""  #: ``reason`` explained with the values involved
    kind: str = ""

    @property
    def explanation(self) -> str:
        return self.detail or self.reason


@dataclass(frozen=True)
class Mismatch:
    """An import by ordinal whose current name differs from the name in the trusted (``verify``) map."""

    name: str
    module: str
    ordinal: int
    address: int
    kind: str
    expected: str
    origin: str = ""


@dataclass(frozen=True)
class RenamePlan:
    actions: Tuple[RenameAction, ...]
    unresolved: Tuple[Unresolved, ...]
    ignored: int  #: input symbols that are not ordinal placeholders
    mismatches: Tuple[Mismatch, ...] = ()

    @property
    def resolved_count(self) -> int:
        return len(self.actions)


def _int_or_zero(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _text(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _coerce_symbol(item: Any) -> ImportSymbol:
    if isinstance(item, ImportSymbol):
        return item
    if isinstance(item, str):
        return ImportSymbol(item)
    if isinstance(item, (tuple, list)):
        if not 1 <= len(item) <= 3 or not isinstance(item[0], str):
            raise TypeError("symbol tuples are (name[, module_hint[, address]])")
        hint = _text(item[1]) if len(item) > 1 else ""
        address = _int_or_zero(item[2]) if len(item) > 2 else 0
        return ImportSymbol(item[0], address, hint)
    if isinstance(item, Mapping):
        name = item.get("name")
        if not isinstance(name, str):
            raise TypeError("symbol mappings need a string 'name'")
        return ImportSymbol(name, _int_or_zero(item.get("address")), _text(item.get("module")),
                            _int_or_zero(item.get("ordinal")), _text(item.get("kind")),
                            item.get("by_ordinal") is True)
    name = getattr(item, "name", None)
    if isinstance(name, str):
        return ImportSymbol(name, _int_or_zero(getattr(item, "address", 0)), _text(getattr(item, "namespace", "")))
    raise TypeError(f"cannot use {type(item).__name__} as an import symbol")


def _ordinal_value(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid ordinal {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit() and value.isascii() and len(value) <= 5:
        return int(value)
    raise ValueError(f"invalid ordinal {value!r}")


def coerce_maps(ordinal_maps: Any) -> OrdinalMap:
    """Accepted map shapes merged into one :class:`OrdinalMap` (earlier entries win)."""
    if isinstance(ordinal_maps, OrdinalMap):
        return ordinal_maps
    if isinstance(ordinal_maps, Mapping):
        result = OrdinalMap()
        for key, value in ordinal_maps.items():
            if isinstance(key, tuple):
                if len(key) != 2:
                    raise ValueError(f"map keys are (module, ordinal), not {key!r}")
                result.add(key[0], _ordinal_value(key[1]), value)
            elif isinstance(key, str) and isinstance(value, Mapping):
                for ordinal, name in value.items():
                    result.add(key, _ordinal_value(ordinal), name)
            else:
                raise ValueError(f"unsupported map entry {key!r}")
        return result
    if isinstance(ordinal_maps, (list, tuple)):
        merged = OrdinalMap()
        for part in ordinal_maps:
            merged.update_from(coerce_maps(part), overwrite=False)
        return merged
    if ordinal_maps is None:
        return OrdinalMap()
    raise TypeError(f"unsupported ordinal map type {type(ordinal_maps).__name__}")


def _missing(maps: OrdinalMap, symbol: ImportSymbol, module: str, ordinal: int) -> Unresolved:
    known = maps.module_size(module)
    if not maps.has_module(module):
        detail = f"no map, DLL or import library consulted has entries for {module}"
        return Unresolved(symbol.name, module, ordinal, symbol.address, REASON_NO_MAP, detail, symbol.kind)
    detail = f"the maps know {known} ordinal(s) of {module}, but not #{ordinal}"
    return Unresolved(symbol.name, module, ordinal, symbol.address, REASON_NOT_IN_MAP, detail, symbol.kind)


def _mismatch(symbol: ImportSymbol, verify: Optional[OrdinalMap]) -> Optional[Mismatch]:
    if verify is None or not symbol.by_ordinal or not symbol.ordinal_hint:
        return None
    module = normalize_module_name(symbol.module_hint)
    if not module:
        return None
    expected = verify.lookup(module, symbol.ordinal_hint)
    if expected is None or symbol.name in (expected, loader_raw_name(expected)):
        return None
    return Mismatch(symbol.name, module, symbol.ordinal_hint, symbol.address, symbol.kind, expected,
                    verify.origin(module, symbol.ordinal_hint))


def build_plan(ordinal_symbols: Iterable[Any], ordinal_maps: Any, *, verify: Optional[OrdinalMap] = None,
               rename_mismatched: bool = False, folded: str = FOLDED_REPORT) -> RenamePlan:
    """Plan renames and explain every placeholder that stays unresolved.

    ``verify`` is a map of trusted names (for example from import libraries,
    whose ordinals are fixed when the DLL is built); imports by ordinal whose
    current, non-placeholder name differs from it are listed as
    :class:`Mismatch` and, with ``rename_mismatched``, renamed as well.
    ``folded`` decides what happens to an ordinal that only has candidates.
    """
    if folded not in FOLDED_MODES:
        raise ValueError(f"folded must be one of {FOLDED_MODES}, not {folded!r}")
    maps = coerce_maps(ordinal_maps)
    actions: List[RenameAction] = []
    unresolved: List[Unresolved] = []
    mismatches: List[Mismatch] = []
    seen = set()
    ignored = 0
    for item in ordinal_symbols:
        symbol = _coerce_symbol(item)
        key = (symbol.name, symbol.address, symbol.kind)
        parsed = parse_ordinal_symbol_ex(symbol.name, symbol.module_hint)
        if parsed is None:
            ignored += 1
            found = _mismatch(symbol, verify) if key not in seen else None
            seen.add(key)
            if found is not None:
                mismatches.append(found)
                if rename_mismatched and is_valid_symbol_name(found.expected):
                    actions.append(RenameAction(symbol.name, found.expected, found.module, found.ordinal,
                                                symbol.address, symbol.kind, found.expected, found.origin,
                                                NOTE_MISMATCH))
            continue
        if key in seen:
            continue
        seen.add(key)
        module = parsed.module or normalize_module_name(symbol.module_hint)
        if symbol.ordinal_hint and symbol.ordinal_hint != parsed.ordinal:
            detail = f"the name says #{parsed.ordinal} but the loader recorded #{symbol.ordinal_hint}"
            unresolved.append(Unresolved(symbol.name, module, parsed.ordinal, symbol.address, REASON_ORDINAL_MISMATCH,
                                         detail, symbol.kind))
            continue
        if not module:
            unresolved.append(Unresolved(symbol.name, "", parsed.ordinal, symbol.address, REASON_NO_MODULE,
                                         "neither the name nor the symbol's namespace names the DLL", symbol.kind))
            continue
        target = maps.lookup(module, parsed.ordinal)
        origin = maps.origin(module, parsed.ordinal)
        note = ""
        if target is None:
            candidates = maps.candidates(module, parsed.ordinal)
            if not candidates:
                unresolved.append(_missing(maps, symbol, module, parsed.ordinal))
                continue
            if folded == FOLDED_REPORT:
                detail = "the code is shared by " + ", ".join(candidates)
                unresolved.append(Unresolved(symbol.name, module, parsed.ordinal, symbol.address, REASON_FOLDED,
                                             detail, symbol.kind))
                continue
            target = candidates[0]
            origin = maps.candidate_origin(module, parsed.ordinal)
            note = "identical code folding; the same code is also " + ", ".join(candidates[1:])
        new_name = parsed.prefix + target
        if not is_valid_symbol_name(new_name):
            unresolved.append(Unresolved(symbol.name, module, parsed.ordinal, symbol.address, REASON_BAD_NAME,
                                         f"the new name ({len(new_name)} characters) is too long or not printable",
                                         symbol.kind))
            continue
        if new_name == symbol.name:
            continue
        actions.append(RenameAction(symbol.name, new_name, module, parsed.ordinal, symbol.address, symbol.kind,
                                    target, origin, note))
    return RenamePlan(tuple(actions), tuple(unresolved), ignored, tuple(mismatches))


def plan_renames(ordinal_symbols: Union[Sequence[Any], Iterable[Any]], ordinal_maps: Any) -> List[RenameAction]:
    """Renames for every ordinal placeholder whose (module, ordinal) a map knows, in input order."""
    return list(build_plan(ordinal_symbols, ordinal_maps).actions)


def modules_of(ordinal_symbols: Iterable[Any]) -> List[str]:
    """Sorted modules referenced by the placeholders among ``ordinal_symbols``."""
    modules = set()
    for item in ordinal_symbols:
        symbol = _coerce_symbol(item)
        parsed = parse_ordinal_symbol_ex(symbol.name, symbol.module_hint)
        if parsed is not None and parsed.module:
            modules.add(parsed.module)
    return sorted(modules)
