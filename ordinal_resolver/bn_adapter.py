"""Binary Ninja side: read import symbols from a view, apply planned renames (and types), revert them.

Binary Ninja's PE loader names an import it cannot resolve
``Ordinal_<dll>_<n>`` and creates two symbols for it: an
``ImportAddressSymbol`` at the IAT slot (namespace = the DLL name without
extension) and an ``ExternalSymbol`` in the synthetic extern section.  Both are
renamed by defining a user symbol with the same type, address, namespace,
binding and ordinal, so the original auto symbol comes back when the user
symbol is removed (undo or "Revert").
"""

from __future__ import annotations

import json
import os
import threading
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.errors import ParseError
from .core.import_lib import is_import_library
from .core.map_sources import SOURCE_SUFFIXES, source_kind
from .core.names import PE_EXTENSIONS, loader_raw_name, normalize_arch, normalize_module_name
from .core.ordinal_map import (
    MAX_CANDIDATES,
    Conflict,
    MapDocument,
    OrdinalMap,
    ordinal_forwarders,
    table_from_export_directory,
)
from .core.pdb import (
    MAX_PDB_BYTES,
    CodeView,
    PdbInfo,
    pdb_matches,
    read_codeview,
    read_pdb,
    read_pdb_identity,
    table_with_pdb,
)
from .core.pe_exports import ExportDirectory, Forwarder, parse_export_directory
from .core.pe_imports import ImportThunk, parse_import_table
from .core.planner import FOLDED_REPORT, ImportSymbol, RenameAction, RenamePlan, build_plan, modules_of
from .core.report import COMMENT_PREFIX, comment_for, group_unresolved, tag_text
from .core.results import STATUS_RENAMED, ApplyResult, RevertResult, action_key
from .map_files import load_map_source, read_limited, save_map_file

__all__ = [
    "ApplyResult",
    "DllInfo",
    "ExportSummary",
    "LIBRARIES_KEY",
    "LOGGER",
    "METADATA_KEY",
    "MapSources",
    "Options",
    "Outcome",
    "PLACEHOLDER_SYMBOL_TYPES",
    "RevertResult",
    "STATE_FORMAT",
    "STATE_KEY",
    "STATE_VERSION",
    "TAGS_KEY",
    "TAG_TYPE",
    "ViewSymbol",
    "apply_plan",
    "begin_work",
    "clear_source_cache",
    "collect_import_symbols",
    "count_records",
    "dll_pdb_status",
    "end_work",
    "export_map",
    "export_map_from_dll",
    "find_dll",
    "find_matching_pdb",
    "import_file_names",
    "import_slots",
    "inspect_dll",
    "is_busy",
    "iter_map_files",
    "load_maps",
    "log",
    "map_from_dll",
    "placeholder_modules",
    "probe_source",
    "resolve_view",
    "revert",
    "revertible",
    "task_hooks",
    "unnamed_exports",
    "view_arch",
]

LOGGER = "Ordinal Resolver"
#: The per-view state: ``{"format": STATE_FORMAT, "version": STATE_VERSION, "renames": [...], "tags": [...],
#: "type_libraries": [...]}`` (renames done, addresses tagged, platform type libraries attached).
STATE_KEY = "ordinal_resolver.state"
STATE_FORMAT = "ordinal-resolver-state"
STATE_VERSION = 1
#: Keys of earlier builds (state version 0), read when STATE_KEY is absent and removed on the next write.
METADATA_KEY = "ordinal_resolver.renames"
TAGS_KEY = "ordinal_resolver.tags"
#: Names of the platform type libraries Ordinal Resolver attached to the view (Binary Ninja cannot detach them).
LIBRARIES_KEY = "ordinal_resolver.type_libraries"
_LEGACY_KEYS = MappingProxyType({"renames": METADATA_KEY, "tags": TAGS_KEY, "type_libraries": LIBRARIES_KEY})
TAG_TYPE = "Unresolved Ordinal Import"
TAG_ICON = "\U0001F522"  # "input numbers" emoji
#: Symbol kinds that can carry an import placeholder: the IAT slot and extern symbol the PE loader creates,
#: imported function/data symbols, and functions (jump thunks) named after the import.
PLACEHOLDER_SYMBOL_TYPES = ("ImportAddressSymbol", "ImportedFunctionSymbol", "ImportedDataSymbol",
                            "ExternalSymbol", "FunctionSymbol")
MAX_DLL_BYTES = 256 * 1024 * 1024
MAX_MAP_FILES = 256
MAX_RECORDS_TEXT = 32 * 1024 * 1024
MAX_DIRECTORY_ENTRIES = 100_000
#: Most modules a DLL is looked up for in one run (map files still cover every module).
MAX_DLL_MODULES = 1024
MAX_FORWARDER_DEPTH = 8
MAX_PROJECT_FILES = 100_000
#: Larger files are not read to find out which imports are made by ordinal.
MAX_IMAGE_BYTES = 512 * 1024 * 1024
#: Most parsed map sources kept between runs, and most ordinal entries (names plus candidate lists) they hold.
MAX_CACHED_SOURCES = 1024
MAX_CACHED_SOURCE_ENTRIES = 4_000_000
_DATA_KINDS = ("ImportAddressSymbol", "ExternalSymbol")


def log(level: str, text: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(text, LOGGER)


def _warn_all(warnings: Sequence[str], sink: Optional[List[str]] = None) -> None:
    """Log each of ``warnings`` (data a parser dropped) at warn level and append it to ``sink``."""
    for text in warnings:
        log("warn", text)
        if sink is not None:
            sink.append(text)


@dataclass(frozen=True)
class Options:
    map_paths: Tuple[str, ...] = ()
    dll_search_paths: Tuple[str, ...] = ()
    apply_types: bool = True
    add_comments: bool = True
    show_report: bool = True
    add_tags: bool = True
    folded: str = FOLDED_REPORT
    #: ``(alias, module)`` pairs: imports from ``alias`` are named with the maps of ``module``.
    module_aliases: Tuple[Tuple[str, str], ...] = ()
    #: Also look for ``<module>.dll`` next to the analysed file and in its Binary Ninja project.
    search_binary_location: bool = False
    rename_mismatched: bool = False
    #: Type MSVC-mangled imports from their demangled names when no type library knows them.
    demangled_types: bool = True


@dataclass(frozen=True)
class ViewSymbol:
    info: ImportSymbol
    symbol: Any


@dataclass
class MapSources:
    maps: OrdinalMap = field(default_factory=OrdinalMap)
    #: The sources used, in order of precedence.
    descriptions: List[str] = field(default_factory=list)
    #: What else happened while loading: DLLs not found, aliases and forwarders applied.
    notes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    conflicts: List[Conflict] = field(default_factory=list)
    #: The names of the configured map files, import libraries and .def files (for the modules of the view's
    #: imports by ordinal), used to check names Binary Ninja assigned itself; None when none is configured.
    verify: Optional[OrdinalMap] = None


@dataclass
class Outcome:
    plan: RenamePlan
    sources: MapSources
    applied: Optional[ApplyResult] = None
    already_renamed: int = 0
    #: Cancelled before the rename step: nothing was planned or changed.
    cancelled: bool = False


# ---------------------------------------------------------------------------------------------- one task per view

_BUSY_LOCK = threading.Lock()
_BUSY: Dict[Tuple[str, Any], str] = {}


def _view_key(bv: Any) -> Tuple[str, Any]:
    file = getattr(bv, "file", None)
    session = getattr(file, "session_id", None)
    if isinstance(session, int) and not isinstance(session, bool):
        return ("session", session)
    filename = getattr(file, "filename", None)
    if isinstance(filename, str) and filename:
        return ("file", filename)
    return ("object", id(bv))


def begin_work(bv: Any, what: str) -> bool:
    """Mark ``bv`` as busy with ``what``; False when another Ordinal Resolver task already runs on it."""
    key = _view_key(bv)
    with _BUSY_LOCK:
        if key in _BUSY:
            return False
        _BUSY[key] = what
        return True


def end_work(bv: Any) -> None:
    with _BUSY_LOCK:
        _BUSY.pop(_view_key(bv), None)


def is_busy(bv: Any) -> Optional[str]:
    """What Ordinal Resolver is doing with ``bv``, or None."""
    with _BUSY_LOCK:
        return _BUSY.get(_view_key(bv))


_StopHook = Optional[Callable[[], bool]]
_ProgressHook = Optional[Callable[[str], None]]
_HOOKS: Dict[Tuple[str, Any], Tuple[_StopHook, _ProgressHook]] = {}


@contextmanager
def task_hooks(bv: Any, should_stop: _StopHook = None, progress: _ProgressHook = None) -> Iterator[None]:
    """While active, :func:`revert` on ``bv`` (called without its own hooks) polls ``should_stop`` and reports
    ``progress``; the plugin's background task installs them around the call."""
    key = _view_key(bv)
    with _BUSY_LOCK:
        _HOOKS[key] = (should_stop, progress)
    try:
        yield
    finally:
        with _BUSY_LOCK:
            _HOOKS.pop(key, None)


def _task_hooks_of(bv: Any) -> Tuple[_StopHook, _ProgressHook]:
    with _BUSY_LOCK:
        return _HOOKS.get(_view_key(bv), (None, None))


# ---------------------------------------------------------------------------------------------- reading the view


def view_arch(bv: Any) -> str:
    """Architecture key ("x86", "x64", ...) of a view, "" when unknown."""
    for holder in (getattr(bv, "arch", None), getattr(bv, "platform", None)):
        name = getattr(holder, "name", None)
        key = normalize_arch(name) if isinstance(name, str) else ""
        if key and key != "any":
            return key
    return ""


def _raw_name(symbol: Any) -> str:
    for attribute in ("raw_name", "name"):
        value = getattr(symbol, attribute, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _special_namespaces(bv: Any) -> set:
    names = set()
    for getter in ("internal_namespace", "external_namespace"):
        try:
            names.add(str(getattr(bv, getter)()))
        except Exception:  # noqa: BLE001 - older APIs or fakes without these helpers
            continue
    return names


def _external_libraries(bv: Any) -> List[Any]:
    getter = getattr(bv, "get_external_libraries", None)
    if not callable(getter):
        return []
    try:
        return list(getter() or [])
    except Exception:  # noqa: BLE001 - the API is optional; its absence only loses a hint
        return []


def _external_library_mapping(bv: Any) -> Dict[str, str]:
    """``symbol name -> import file``: the PE loader's metadata, then the view's external locations."""
    result: Dict[str, str] = {}
    try:
        value = bv.query_metadata("SymbolExternalLibraryMapping")
    except Exception:  # noqa: BLE001 - KeyError when absent; anything else means unusable
        value = None
    if isinstance(value, dict):
        result.update({k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)})
    getter = getattr(bv, "get_external_locations", None)
    if callable(getter):
        try:
            locations = list(getter() or [])
        except Exception:  # noqa: BLE001
            locations = []
        for location in locations:
            try:
                name = _raw_name(location.source_symbol)
                library = getattr(location.library, "name", None)
            except Exception:  # noqa: BLE001
                continue
            if name and isinstance(library, str) and library:
                result.setdefault(name, library)
    return result


def import_file_names(bv: Any) -> Dict[str, List[str]]:
    """``module -> [import file names]`` ("ws2_32" -> ["WS2_32.dll"]) as the view records them."""
    names: List[str] = list(_external_library_mapping(bv).values())
    for library in _external_libraries(bv):
        try:
            name = library.name
        except Exception:  # noqa: BLE001 - a stale library object only loses a hint
            continue
        if isinstance(name, str):
            names.append(name)
    result: Dict[str, List[str]] = {}
    for name in names:
        module = normalize_module_name(name)
        if module and name not in result.setdefault(module, []):
            result[module].append(name)
    return result


def _backing_files(bv: Any) -> Dict[str, str]:
    """``module -> path`` of the project files backing the view's external libraries."""
    result: Dict[str, str] = {}
    for library in _external_libraries(bv):
        try:
            name = library.name
            backing = library.backing_file
        except Exception:  # noqa: BLE001
            continue
        if backing is None:
            continue
        path = _project_file_path(backing)
        module = normalize_module_name(name) if isinstance(name, str) else ""
        if module and path:
            result.setdefault(module, path)
    return result


def _project_file_path(project_file: Any) -> str:
    for attribute in ("path_on_disk",):
        try:
            value = getattr(project_file, attribute)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(value, str) and value and os.path.isfile(value):
            return value
    return ""


def _symbols_of_type(bv: Any, sym_type: Any) -> List[Any]:
    try:
        found = list(bv.get_symbols_of_type(sym_type))
    except Exception as exc:  # noqa: BLE001
        log("warn", f"could not list {getattr(sym_type, 'name', sym_type)} symbols: {exc}")
        return []
    if found:
        return found
    # Fall back to one query per namespace in case the default query covers only the default namespace.
    try:
        namespaces = list(getattr(bv, "namespaces", []) or [])
    except Exception:  # noqa: BLE001
        namespaces = []
    for namespace in namespaces:
        try:
            found.extend(bv.get_symbols_of_type(sym_type, None, None, namespace))
        except Exception:  # noqa: BLE001
            continue
    return found


def _address_size(bv: Any) -> int:
    for holder in (getattr(bv, "arch", None), bv):
        size = getattr(holder, "address_size", None)
        if isinstance(size, int) and size in (4, 8):
            return size
    return 0


def _image_base(bv: Any, fallback: int) -> int:
    """Address the view maps RVA 0 at (it differs from the file's ImageBase after a rebase)."""
    for attribute in ("image_base", "start"):
        try:
            value = getattr(bv, attribute)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return fallback


def import_slots(bv: Any, warnings: Optional[List[str]] = None) -> Optional[Dict[int, ImportThunk]]:
    """``IAT slot address -> thunk`` from the import tables of the file the view was loaded from.

    The PE loader relocates every IAT slot, so the view itself reads the
    address of the extern symbol there; the file (the view's Raw parent)
    still holds the import lookup tables.  None when there is no parent view
    or it is not a readable PE file.  What the import-table parser skipped
    (damaged descriptors, caps) is logged at warn level and appended to
    ``warnings``.  When ``warnings`` is a list, a None result also appends one
    note there (logged at warn level) naming why the tables were not read.
    """
    def unavailable(reason: str) -> None:
        text = (f"import tables not read: {reason}; imports by ordinal were recognised only from IAT slots "
                f"without a relocation, so names Binary Ninja assigned may not have been checked")
        if warnings is None:
            log("debug", text)
        else:
            _warn_all([text], warnings)

    try:
        parent = bv.parent_view
    except Exception as exc:  # noqa: BLE001 - an API or a view without a parent
        unavailable(f"the view has no readable parent view ({exc})")
        return None
    if parent is None:
        unavailable("the view has no raw parent view")
        return None
    try:
        start = getattr(parent, "start", 0)
        # BinaryView has a ``length`` property but no ``__len__``.
        length = getattr(parent, "length", None)
        if isinstance(length, bool) or not isinstance(length, int):
            end = getattr(parent, "end", None)
            usable = all(isinstance(value, int) and not isinstance(value, bool) for value in (start, end))
            length = end - start if usable else 0
        if not isinstance(start, int) or not 0 < length <= MAX_IMAGE_BYTES:
            unavailable(f"the file is {length} bytes (at most {MAX_IMAGE_BYTES} are read)")
            return None
        data = parent.read(start, length)
    except Exception as exc:  # noqa: BLE001
        unavailable(str(exc))
        return None
    if not isinstance(data, (bytes, bytearray)) or len(data) != length:
        unavailable(f"reading the file's {length} bytes returned "
                    f"{len(data) if isinstance(data, (bytes, bytearray)) else 'no data'}")
        return None
    try:
        table = parse_import_table(bytes(data))
    except ParseError as exc:
        unavailable(str(exc))
        return None
    _warn_all([f"import tables of the view's file: {w}" for w in table.warnings], warnings)
    base = _image_base(bv, table.image_base)
    return {base + rva: thunk for rva, thunk in table.by_rva().items()}


def _imports_by_ordinal(bv: Any, address: int, ordinal: int) -> bool:
    """True when the IAT slot at ``address`` reads ``IMAGE_ORDINAL_FLAG | ordinal`` in the view.

    Only a fallback for views without import tables (see :func:`import_slots`):
    a slot under a relocation reads the relocated value, not the thunk, so it
    proves nothing.
    """
    size = _address_size(bv)
    if not size or not 0 < ordinal <= 0xFFFF:
        return False
    try:
        if bv.range_contains_relocation(address, size):
            return False
    except Exception:  # noqa: BLE001 - an API without relocation queries: read as is
        pass
    try:
        data = bv.read(address, size)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(data, (bytes, bytearray)) or len(data) != size:
        return False
    value = int.from_bytes(bytes(data), "little")
    flag = 1 << (8 * size - 1)
    return value & ~flag == ordinal and bool(value & flag)


def _confirmed_by_ordinal(bv: Any, info: ImportSymbol,
                          slots: Optional[Dict[int, ImportThunk]]) -> Optional[ImportSymbol]:
    """``info`` (an IAT slot) marked as imported by ordinal, completed with the module and ordinal of the import
    table where the symbol lacks them; None when the import is not (known to be) made by ordinal."""
    if slots is None:
        if _imports_by_ordinal(bv, info.address, info.ordinal_hint):
            return ImportSymbol(info.name, info.address, info.module_hint, info.ordinal_hint, info.kind, True)
        return None
    thunk = slots.get(info.address)
    if thunk is None or thunk.ordinal is None or not 0 < thunk.ordinal <= 0xFFFF:
        return None
    if info.ordinal_hint and info.ordinal_hint != thunk.ordinal:
        return None
    module = normalize_module_name(info.module_hint)
    if module and module != normalize_module_name(thunk.module):
        return None
    return ImportSymbol(info.name, info.address, info.module_hint or thunk.module, thunk.ordinal, info.kind, True)


def collect_import_symbols(bv: Any, warnings: Optional[List[str]] = None) -> List[ViewSymbol]:
    """Every symbol of a ``PLACEHOLDER_SYMBOL_TYPES`` kind, sorted by (address, kind, name).

    ``ImportSymbol.by_ordinal`` is set for the symbols of an import that the
    file's import table (see :func:`import_slots`, which also fills
    ``warnings``) says is made by ordinal.
    """
    special = _special_namespaces(bv)
    libraries = _external_library_mapping(bv)
    result: Dict[Tuple[int, str, str], ImportSymbol] = {}
    symbols: Dict[Tuple[int, str, str], Any] = {}
    for kind in PLACEHOLDER_SYMBOL_TYPES:
        sym_type = getattr(bn.SymbolType, kind, None)
        if sym_type is None:
            continue
        for symbol in _symbols_of_type(bv, sym_type):
            name = _raw_name(symbol)
            address = getattr(symbol, "address", None)
            if not name or not isinstance(address, int):
                continue
            namespace = getattr(symbol, "namespace", None)
            hint = "" if namespace is None else str(namespace)
            if hint in special:
                hint = ""
            if not hint:
                hint = libraries.get(name, "")
            ordinal = getattr(symbol, "ordinal", 0)
            ordinal = ordinal if isinstance(ordinal, int) and not isinstance(ordinal, bool) else 0
            key = (address, kind, name)
            if key not in result:
                result[key] = ImportSymbol(name, address, hint, ordinal, kind)
                symbols[key] = symbol
    slots = import_slots(bv, warnings) if any(i.kind == "ImportAddressSymbol" for i in result.values()) else None
    confirmed = set()
    for key, info in list(result.items()):
        if info.kind != "ImportAddressSymbol":
            continue
        checked = _confirmed_by_ordinal(bv, info, slots)
        if checked is not None:
            result[key] = checked
            confirmed.add((normalize_module_name(checked.module_hint), checked.ordinal_hint, checked.name))
    collected = []
    for key in sorted(result):
        info = result[key]
        if not info.by_ordinal and (normalize_module_name(info.module_hint), info.ordinal_hint, info.name) in confirmed:
            info = ImportSymbol(info.name, info.address, info.module_hint, info.ordinal_hint, info.kind, True)
        collected.append(ViewSymbol(info, symbols[key]))
    return collected


def placeholder_modules(bv: Any) -> List[str]:
    """Modules the view imports by ordinal placeholder."""
    return modules_of([vs.info for vs in collect_import_symbols(bv)])


# ---------------------------------------------------------------------------------------------- ordinal maps


def _base_name(name: str) -> str:
    """Last component of a Windows or POSIX path on every OS (``os.path.basename`` keeps backslashes on POSIX)."""
    return name.strip().replace("\\", "/").rsplit("/", 1)[-1]


def _directory_listing(directory: str) -> Dict[str, Tuple[str, str]]:
    """``lower-case name -> (name, path)`` of the files in ``directory``.

    Empty when the directory cannot be listed or holds more than
    ``MAX_DIRECTORY_ENTRIES`` entries.  Directory iteration order is file-system
    dependent (alphabetical on NTFS, hash order on ext4), so the result must not
    depend on it: among case variants of one name (case-sensitive file systems)
    the smallest name wins.
    """
    found: Dict[str, Tuple[str, str]] = {}
    try:
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_DIRECTORY_ENTRIES:
                    return {}
                lowered = entry.name.lower()
                if lowered in found and found[lowered][0] <= entry.name:
                    continue
                if entry.is_file():
                    found[lowered] = (entry.name, entry.path)
    except OSError:
        return {}
    return found


def find_dll(directory: str, module: str, file_names: Sequence[str] = (),
             listings: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None) -> Optional[str]:
    """Path of the DLL for ``module`` in ``directory`` (case-insensitive), or None.

    The import's own file names (``file_names``, e.g. "WINSPOOL.DRV") are
    tried first, then ``<module>`` with every PE extension the loader accepts.
    A case-insensitive match needs a directory listing, which is skipped for a
    directory with more than ``MAX_DIRECTORY_ENTRIES`` entries.  ``listings``
    caches the listings across calls (``directory -> listing``), so a run that
    looks for many modules lists each directory at most once.
    """
    if not module or not os.path.isdir(directory):
        return None
    wanted: List[str] = []
    for name in list(file_names) + [module + extension for extension in PE_EXTENSIONS]:
        base = _base_name(name) if isinstance(name, str) else ""
        if base and normalize_module_name(base) == module and base.lower() not in wanted:
            wanted.append(base.lower())
    for name in wanted:
        direct = os.path.join(directory, name)
        if os.path.isfile(direct):
            return direct
    if listings is None:
        found = _directory_listing(directory)
    else:
        if directory not in listings:
            listings[directory] = _directory_listing(directory)
        found = listings[directory]
    for name in wanted:
        if name in found:
            return found[name][1]
    return None


def _source_module(name: str) -> str:
    """The module a map-source file name stands for (``"WS2_32.Lib"`` -> ``"ws2_32"``), or ""."""
    lowered = name.lower()
    for suffix in sorted(SOURCE_SUFFIXES, key=len, reverse=True):
        if lowered.endswith(suffix) and len(name) > len(suffix):
            return normalize_module_name(name[: -len(suffix)])
    return ""


def _select_map_files(matches: List[str], wanted: Optional[Set[str]]) -> Tuple[List[str], int]:
    """(at most ``MAX_MAP_FILES`` of ``matches`` in their given order, how many were taken for ``wanted``).

    Without ``wanted`` the first ones are taken.  With it, the files named
    after a wanted module come first, then the rest in case-insensitive order;
    the selection keeps the order of ``matches`` (which decides precedence).
    """
    if len(matches) <= MAX_MAP_FILES:
        return list(matches), 0
    if not wanted:
        return matches[:MAX_MAP_FILES], 0
    by_case = sorted(matches, key=lambda n: (n.lower(), n))
    preferred = [n for n in by_case if _source_module(n) in wanted][:MAX_MAP_FILES]
    chosen = set(preferred)
    chosen.update([n for n in by_case if n not in chosen][:MAX_MAP_FILES - len(preferred)])
    return [n for n in matches if n in chosen], len(preferred)


def iter_map_files(paths: Sequence[str], warnings: Optional[List[str]] = None,
                   wanted: Optional[Set[str]] = None) -> Iterator[str]:
    """Map sources named by ``paths``: files as given, directories' map, ``.lib`` and ``.def`` files (sorted).

    A directory with more than ``MAX_MAP_FILES`` candidates is truncated, and a
    warning is appended to ``warnings``.  ``wanted`` (normalised module names)
    chooses which files survive the cut: the ones named after a wanted module
    first, then the rest in case-insensitive alphabetical order.
    """
    for path in paths:
        if not isinstance(path, str) or not path.strip():
            continue
        path = os.path.expanduser(path.strip())
        if os.path.isdir(path):
            try:
                names = sorted(os.listdir(path))
            except OSError as exc:
                if warnings is not None:
                    warnings.append(f"{path}: cannot list the directory ({exc})")
                continue
            matches = [n for n in names if n.lower().endswith(SOURCE_SUFFIXES)]
            selected, preferred = _select_map_files(matches, wanted)
            if len(matches) > MAX_MAP_FILES and warnings is not None:
                if preferred:
                    warnings.append(f"{path}: {len(matches)} map files, only {MAX_MAP_FILES} are read: the "
                                    f"{preferred} named after modules this view imports, then the first "
                                    f"{MAX_MAP_FILES - preferred} of the rest (alphabetically)")
                else:
                    warnings.append(f"{path}: {len(matches)} map files, only the first {MAX_MAP_FILES} "
                                    f"(alphabetically) are read")
            for name in selected:
                candidate = os.path.join(path, name)
                if os.path.isfile(candidate):
                    yield candidate
        else:
            yield path


# Parsed map sources, kept between runs: reading a large import library costs far more than parsing it, and
# "Resolve automatically" reads every configured source on each open.  Keyed by the file's normalised path,
# size, modification time and file id, so a changed file is read again.  The documents are frozen dataclasses
# of tuples, so sharing one between runs cannot leak changes.  Failed reads are never cached.
_SourceKey = Tuple[str, int, int, int]
_SOURCE_CACHE_LOCK = threading.Lock()
_SOURCE_CACHE: "OrderedDict[_SourceKey, Tuple[MapDocument, Tuple[str, ...], int]]" = OrderedDict()
_SOURCE_CACHE_SIZE = {"entries": 0}


def _source_cache_key(path: str) -> Optional[_SourceKey]:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (os.path.normcase(os.path.abspath(path)), info.st_size, info.st_mtime_ns, info.st_ino)


def clear_source_cache() -> None:
    """Forget every parsed map source (they are read again on the next run)."""
    with _SOURCE_CACHE_LOCK:
        _SOURCE_CACHE.clear()
        _SOURCE_CACHE_SIZE["entries"] = 0


def _forget_cached_source(path: str) -> None:
    """Drop every cached parse of ``path``: a file rewritten in place may keep its size, time and file id."""
    name = os.path.normcase(os.path.abspath(path))
    with _SOURCE_CACHE_LOCK:
        for key in [k for k in _SOURCE_CACHE if k[0] == name]:
            _SOURCE_CACHE_SIZE["entries"] -= _SOURCE_CACHE.pop(key)[2]


def _cached_map_source(path: str, warnings: List[str]) -> MapDocument:
    """:func:`load_map_source` through the cache.  What the parser skipped is appended to ``warnings`` on every
    call, cache hit or not; ParseError and OSError propagate and leave nothing cached."""
    key = _source_cache_key(path)
    if key is not None:
        with _SOURCE_CACHE_LOCK:
            hit = _SOURCE_CACHE.get(key)
            if hit is not None:
                _SOURCE_CACHE.move_to_end(key)
        if hit is not None:
            warnings.extend(hit[1])
            return hit[0]
    skipped: List[str] = []
    document = load_map_source(path, skipped)
    warnings.extend(skipped)
    size = document.entry_count() + document.candidate_count() + 1
    if key is not None and size <= MAX_CACHED_SOURCE_ENTRIES:
        with _SOURCE_CACHE_LOCK:
            old = _SOURCE_CACHE.pop(key, None)
            if old is not None:
                _SOURCE_CACHE_SIZE["entries"] -= old[2]
            _SOURCE_CACHE[key] = (document, tuple(skipped), size)
            _SOURCE_CACHE_SIZE["entries"] += size
            while (len(_SOURCE_CACHE) > MAX_CACHED_SOURCES
                   or _SOURCE_CACHE_SIZE["entries"] > MAX_CACHED_SOURCE_ENTRIES):
                _old_key, (_doc, _skipped, old_size) = _SOURCE_CACHE.popitem(last=False)
                _SOURCE_CACHE_SIZE["entries"] -= old_size
    return document


@dataclass(frozen=True)
class DllInfo:
    """A DLL read from disk: its export directory and the module names it answers to.

    The file's bytes are not kept: once the export directory is parsed they
    are not needed, and a run may inspect many DLLs of up to MAX_DLL_BYTES.
    """

    path: str
    directory: ExportDirectory
    modules: Tuple[str, ...]

    @property
    def arch(self) -> str:
        return self.directory.arch


def _dll_warnings(path: str, directory: ExportDirectory) -> Tuple[str, ...]:
    """What the export-directory parser dropped from the DLL at ``path``, one message each."""
    return tuple(f"{path}: {warning}" for warning in directory.warnings)


def inspect_dll(path: str, extra_modules: Sequence[str] = ()) -> DllInfo:
    """Read a DLL; it answers to its file name, its export-directory name and ``extra_modules``.

    What the export-directory parser dropped (``directory.warnings``) is logged at warn level.
    """
    directory = parse_export_directory(read_limited(path, MAX_DLL_BYTES))
    _warn_all(_dll_warnings(path, directory))
    modules: List[str] = []
    for module in [os.path.basename(path), directory.dll_name or ""] + list(extra_modules):
        normalized = normalize_module_name(module)
        if normalized and normalized not in modules:
            modules.append(normalized)
    return DllInfo(path, directory, tuple(modules))


@dataclass(frozen=True)
class _DllExports:
    """What a run needs of an inspected DLL once its export directory has been read.

    Keeping this instead of the :class:`DllInfo` lets the export directory (one
    object per export-table slot) be freed as soon as the DLL is inspected.
    """

    path: str
    arch: str
    modules: Tuple[str, ...]
    ordinals: Tuple[Tuple[int, str], ...]
    by_ordinal: Dict[int, Forwarder]
    forwarded: int
    #: What the export-directory parser dropped (see :func:`inspect_dll`), for the run's problems.
    warnings: Tuple[str, ...] = ()


def _dll_exports(info: DllInfo) -> _DllExports:
    module = info.modules[0] if info.modules else "dll"  # the table's module name itself is not used
    plain = table_from_export_directory(info.directory, module, forwarders=False)
    table = table_from_export_directory(info.directory, module)
    return _DllExports(info.path, info.arch, info.modules, table.ordinals, ordinal_forwarders(info.directory),
                       len(table) - len(plain), _dll_warnings(info.path, info.directory))


def _exports_map(exports: _DllExports, origin: str, wanted: Optional[Set[str]] = None,
                 ) -> Tuple[OrdinalMap, List[Tuple[str, int, Forwarder, str]], int]:
    result = OrdinalMap()
    pending: List[Tuple[str, int, Forwarder, str]] = []
    for module in exports.modules:
        if wanted is not None and module not in wanted:
            continue
        for ordinal, name in exports.ordinals:
            result.add(module, ordinal, name, origin=origin)
        for ordinal, target in exports.by_ordinal.items():
            pending.append((module, ordinal, target, origin))
    return result, pending, exports.forwarded


def _dll_map(info: DllInfo, origin: str, wanted: Optional[Set[str]] = None,
             ) -> Tuple[OrdinalMap, List[Tuple[str, int, Forwarder, str]], int]:
    """(map, '#n' forwarders, entries named after a by-name forwarder) of a DLL for the modules it answers to."""
    return _exports_map(_dll_exports(info), origin, wanted)


def map_from_dll(path: str) -> Tuple[OrdinalMap, str]:
    """Named exports of a DLL on disk, keyed by its file name and by the name in its export directory."""
    info = inspect_dll(path)
    result, _pending, _forwarded = _dll_map(info, path)
    arch = info.arch or "unknown architecture"
    return result, f"{path} ({'/'.join(info.modules) or '?'}, {arch}): {len(result)} entries"


def _arch_mismatch(dll_arch: str, arch: str) -> bool:
    return bool(dll_arch and arch and dll_arch != arch)


def _mismatch_text(path: str, dll_arch: str, arch: str) -> str:
    return (f"{path} is {dll_arch} but the view is {arch}; skipped, because a DLL of another architecture "
            f"numbers its named exports differently")


def _aliases(options: Options) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for alias, target in options.module_aliases:
        key, value = normalize_module_name(alias), normalize_module_name(target)
        if key and value and key != value:
            result.setdefault(key, value)
    return result


def _binary_locations(bv: Any) -> Tuple[List[str], Dict[str, str]]:
    """(directories next to the analysed file, ``lower-case file name -> path`` of its project's files)."""
    directories: List[str] = []
    file = getattr(bv, "file", None)
    for attribute in ("original_filename", "filename"):
        value = getattr(file, attribute, None)
        if isinstance(value, str) and value and os.path.isabs(value):
            directory = os.path.dirname(value)
            if directory not in directories and os.path.isdir(directory):
                directories.append(directory)
    files: Dict[str, str] = {}
    project = None
    for holder in (bv, file):
        try:
            project = getattr(holder, "project", None)
        except Exception:  # noqa: BLE001
            project = None
        if project is not None:
            break
    if project is not None:
        try:
            project_files = list(getattr(project, "files", []) or [])[:MAX_PROJECT_FILES]
        except Exception:  # noqa: BLE001
            project_files = []
        for project_file in project_files:
            name = getattr(project_file, "name", None)
            path = _project_file_path(project_file)
            if isinstance(name, str) and name and path:
                files.setdefault(_base_name(name).lower(), path)
    return directories, files


def _dll_candidates(module: str, options: Options, file_names: Sequence[str], backing: Dict[str, str],
                    locations: Optional[Tuple[List[str], Dict[str, str]]],
                    listings: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None) -> Iterator[str]:
    """Paths that may hold the DLL of ``module``, best first (``listings``: see :func:`find_dll`)."""
    if module in backing:
        yield backing[module]
    if locations is not None:
        directories, project_files = locations
        for directory in directories:
            found = find_dll(directory, module, file_names, listings)
            if found is not None:
                yield found
        wanted = [_base_name(n).lower() for n in file_names] + [module + e for e in PE_EXTENSIONS]
        for name in wanted:
            if name in project_files:
                yield project_files[name]
                break
    for directory in options.dll_search_paths:
        if not isinstance(directory, str) or not directory.strip():
            continue
        found = find_dll(os.path.expanduser(directory.strip()), module, file_names, listings)
        if found is not None:
            yield found


def _check_search_paths(options: Options, sources: MapSources) -> None:
    for directory in options.dll_search_paths:
        if isinstance(directory, str) and directory.strip():
            expanded = os.path.expanduser(directory.strip())
            if not os.path.isdir(expanded):
                sources.errors.append(f"DLL search path {expanded} does not exist or is not a directory")


def _chosen_source(path: str, dll_module: str, arch: str, wanted: Set[str], allow_arch_mismatch: bool,
                   sources: MapSources) -> Tuple[Optional[OrdinalMap], List[Tuple[str, int, Forwarder, str]], str]:
    """The map of the file chosen in "Resolve Ordinal Imports Using DLL..." (a DLL, import library or .def)."""
    extra = [dll_module] if dll_module else []
    try:
        if _head(path)[:2] == b"MZ":
            info = inspect_dll(path, extra)
            sources.errors.extend(_dll_warnings(path, info.directory))
            if _arch_mismatch(info.arch, arch):
                if not allow_arch_mismatch:
                    sources.errors.append(_mismatch_text(path, info.arch, arch))
                    return None, [], ""
                sources.errors.append(f"{path} is {info.arch} but the view is {arch}; used anyway as you "
                                      f"confirmed, so names from its named exports may be wrong")
            part, pending, forwarded = _dll_map(info, path)
            unmatched = [m for m in info.modules if m not in wanted]
            if len(unmatched) == len(info.modules):
                sources.errors.append(f"{path} provides {'/'.join(info.modules)}, which this view does not import "
                                      f"by ordinal; none of its names apply")
            detail = f"chosen DLL; {'/'.join(info.modules)}, {info.arch or 'unknown architecture'}"
            if forwarded:
                detail += f"; {forwarded} ordinal-only forwarder(s) named after their target"
            return part, pending, detail
        skipped: List[str] = []
        document = load_map_source(path, skipped)
        _warn_all(skipped, sources.errors)
        part = document.ordinal_map(arch, None, origin=path)
        modules = document.modules()
        if dll_module and len(modules) == 1:
            for ordinal, name in part.ordinals(modules[0]).items():
                part.add(dll_module, ordinal, name, origin=path)
            modules.append(dll_module)
        if not set(modules) & wanted:
            sources.errors.append(f"{path} names {'/'.join(modules) or 'no module'}, which this view does not "
                                  f"import by ordinal; none of its names apply")
        elif not len(part.subset(wanted)):
            arches = sorted({t.arch for t in document.tables if t.module in wanted})
            sources.errors.append(f"{path} has tables for {'/'.join(arches)} only; none applies to this "
                                  f"{arch or 'unknown-architecture'} view")
        return part, [], f"chosen {source_kind(path)}; {'/'.join(modules) or 'no module'}"
    except (OSError, ParseError) as exc:
        sources.errors.append(f"{path}: {exc}")
        return None, [], ""


def _head(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(8)


def probe_source(path: str) -> Tuple[Tuple[str, ...], str]:
    """(modules a chosen file provides, its architecture or "") for a DLL, import library or .def file."""
    if _head(path)[:2] == b"MZ":
        info = inspect_dll(path)
        return info.modules, info.arch
    return tuple(load_map_source(path).modules()), ""


class _Cancelled(Exception):
    """The user cancelled while the maps were loading (raised by :func:`load_maps`, handled by :func:`resolve_view`)."""


def _check_stop(should_stop: Optional[Callable[[], bool]]) -> None:
    if should_stop is not None and should_stop():
        raise _Cancelled()


def load_maps(bv: Any, modules: Sequence[str], options: Options, dll_path: Optional[str] = None, *,
              dll_module: str = "", allow_arch_mismatch: bool = False,
              verify_modules: Sequence[str] = (), should_stop: Optional[Callable[[], bool]] = None) -> MapSources:
    """Ordinal maps for ``modules``.

    Earlier sources win: the chosen file, map files, and a DLL for each
    module (a project file backing the import, then -- when enabled -- the
    analysed file's directory and project, then the DLL search paths).  No
    maps are bundled.  A DLL whose architecture differs from the view's is
    skipped.  Module aliases and ordinal-only exports forwarded by ordinal are
    resolved last.  DLLs are looked up for at most ``MAX_DLL_MODULES`` modules
    (in sorted order).  ``should_stop`` is polled before each map file, module
    and DLL candidate; when it returns True, the private ``_Cancelled``
    exception ends the load.

    The map files (``Options.map_paths``) also give ``MapSources.verify`` for
    ``modules`` and ``verify_modules``: names Binary Ninja assigned to imports
    by ordinal are checked against it.
    """
    sources = MapSources()
    arch = view_arch(bv)
    aliases = _aliases(options)
    wanted: Set[str] = {normalize_module_name(m) for m in modules if normalize_module_name(m)}
    wanted |= {aliases[m] for m in list(wanted) if m in aliases}
    if dll_module:
        wanted.add(normalize_module_name(dll_module))
    parts: List[Tuple[OrdinalMap, Callable[[int, int], str]]] = []
    pending: List[Tuple[str, int, Forwarder, str]] = []

    if dll_path:
        chosen, chosen_pending, detail = _chosen_source(dll_path, normalize_module_name(dll_module), arch, wanted,
                                                        allow_arch_mismatch, sources)
        if chosen is not None:
            pending += chosen_pending
            parts.append((chosen, lambda relevant, new, p=dll_path, d=detail:
                          f"{p} ({d}): {relevant} relevant entries ({new} new)"))

    # The files named after modules to check (``verify_modules``) are wanted from a large directory as well;
    # forwarder targets are known only once the DLLs are read, so they cannot choose files.
    verified = {normalize_module_name(m) for m in verify_modules if normalize_module_name(m)}
    map_documents: List[Tuple[str, MapDocument]] = []
    for path in iter_map_files(options.map_paths, sources.errors, wanted | verified):
        _check_stop(should_stop)
        try:
            skipped: List[str] = []
            map_documents.append((path, _cached_map_source(path, skipped)))
            _warn_all(skipped, sources.errors)
        except (OSError, ParseError) as exc:
            sources.errors.append(f"{path}: {exc}")

    _check_search_paths(options, sources)
    import_files = import_file_names(bv)
    backing = _backing_files(bv)
    locations = _binary_locations(bv) if options.search_binary_location else None
    dll_parts: List[Tuple[OrdinalMap, Callable[[int, int], str]]] = []
    notes: List[str] = []
    cache: Dict[str, Optional[_DllExports]] = {}  # never the export directories: they can be ~11 MB each
    listings: Dict[str, Dict[str, Tuple[str, str]]] = {}
    reported: Set[str] = set()
    dll_modules = sorted(wanted)
    if len(dll_modules) > MAX_DLL_MODULES:
        notes.append(f"{len(dll_modules)} modules to name; DLLs were looked up for the first {MAX_DLL_MODULES} "
                     f"(alphabetically) only, the maps cover them all")
        dll_modules = dll_modules[:MAX_DLL_MODULES]
    for module in dll_modules:
        _check_stop(should_stop)
        used = None
        for candidate in _dll_candidates(module, options, import_files.get(module, []), backing, locations,
                                         listings):
            _check_stop(should_stop)
            if candidate not in cache:
                try:
                    cache[candidate] = _dll_exports(inspect_dll(candidate))
                except (OSError, ParseError) as exc:
                    cache[candidate] = None
                    sources.errors.append(f"{candidate}: {exc}")
            info = cache[candidate]
            if info is None:
                continue
            if _arch_mismatch(info.arch, arch):
                sources.errors.append(_mismatch_text(candidate, info.arch, arch))
                continue
            used = info
            break
        if used is None:
            if any(isinstance(d, str) and d.strip() for d in options.dll_search_paths):
                names = ", ".join(sorted({n.lower() for n in import_files.get(module, [])}) or [f"{module}.dll"])
                searched = ", ".join(d.strip() for d in options.dll_search_paths if isinstance(d, str) and d.strip())
                notes.append(f"{names} not found (for {arch or 'this architecture'}) in: {searched}")
            continue
        if used.path not in reported:  # logged when inspected; listed once per run however many modules use it
            reported.add(used.path)
            sources.errors.extend(used.warnings)
        info = _DllExports(used.path, used.arch, tuple(dict.fromkeys(used.modules + (module,))), used.ordinals,
                           used.by_ordinal, used.forwarded)
        part, part_pending, forwarded = _exports_map(info, used.path, wanted)
        pending += part_pending
        suffix = f"; {forwarded} ordinal-only forwarder(s) named after their target" if forwarded else ""
        dll_parts.append((part, lambda relevant, new, i=info, s=suffix:
                          f"{i.path} ({'/'.join(i.modules)}, {i.arch or 'unknown architecture'}{s}): "
                          f"{relevant} relevant entries ({new} new)"))

    wanted |= {normalize_module_name(target.module) for _m, _o, target, _org in pending
               if normalize_module_name(target.module)}
    checked = wanted | verified
    verify = OrdinalMap()
    for path, document in map_documents:
        part = document.ordinal_map(arch, wanted, origin=path)
        if not len(part) and not part.candidate_count():
            arches = sorted({t.arch for t in document.tables if t.module in wanted})
            if arches:
                sources.errors.append(f"{path} has tables for {'/'.join(arches)} only; none applies to this "
                                      f"{arch or 'unknown-architecture'} view")
        parts.append((part, lambda relevant, new, p=path: f"{p}: {relevant} relevant entries ({new} new)"))
        verify.update_from(document.ordinal_map(arch, checked, origin=path))
    if map_documents:
        sources.verify = verify
    parts += dll_parts

    for part, describe in parts:
        relevant = part.subset(wanted)
        stored = sources.maps.update_from(relevant, conflicts=sources.conflicts)
        sources.descriptions.append(describe(len(relevant), stored))
    sources.notes += notes
    _apply_aliases(sources, aliases, modules)
    _resolve_forwarders(sources, pending)
    return sources


def _apply_aliases(sources: MapSources, aliases: Dict[str, str], modules: Sequence[str]) -> None:
    maps = sources.maps
    for alias in sorted({normalize_module_name(m) for m in modules} & set(aliases)):
        target = aliases[alias]
        added = 0
        for ordinal, name in maps.ordinals(target).items():
            origin = f"{maps.origin(target, ordinal) or '?'} via alias {alias}={target}"
            added += maps.add(alias, ordinal, name, origin=origin)
        for (module, ordinal), names, origin in maps.candidate_items():
            if module == target:
                maps.add_candidates(alias, ordinal, names, origin=f"{origin} via alias {alias}={target}")
        sources.notes.append(f"module alias {alias} = {target}: {added} entries")


def _resolve_forwarders(sources: MapSources, pending: List[Tuple[str, int, Forwarder, str]]) -> None:
    maps = sources.maps
    resolved = 0
    for _round in range(MAX_FORWARDER_DEPTH):
        progress = False
        for module, ordinal, target, origin in pending:
            if maps.lookup(module, ordinal) is not None:
                continue
            target_module = normalize_module_name(target.module)
            name = maps.lookup(target_module, target.ordinal) if target.ordinal is not None else None
            if name is None:
                continue
            via = maps.origin(target_module, target.ordinal) or "?"
            try:
                maps.add(module, ordinal, name,
                         origin=f"{origin}: forwarded to {target_module}!#{target.ordinal} ({via})")
            except ValueError:  # an exporter ordinal no import can use (above 65535)
                continue
            resolved += 1
            progress = True
        if not progress:
            break
    if resolved:
        sources.notes.append(f"{resolved} ordinal-only export(s) forwarded by ordinal, named through the "
                                    f"target module's map")


# ---------------------------------------------------------------------------------------------- applying


@contextmanager
def _undo_group(bv: Any) -> Iterator[None]:
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    state = begin() if callable(begin) else None
    try:
        yield
    finally:
        commit = getattr(bv, "commit_undo_actions", None)
        if callable(commit):
            if state is None:
                commit()
            else:
                commit(state)


def _demangle(bv: Any, raw: str) -> Tuple[str, str, Any]:
    """(short name, full name, type) the way the PE loader derives them for an MSVC-mangled name.

    The loader names a mangled import ``short + type.get_string_after_name()``
    (for example ``AfxWinInit(...)``); a name that is not mangled, or cannot
    be demangled, is returned unchanged with type None.
    """
    if not raw.startswith("?"):
        return raw, raw, None
    target = getattr(bv, "platform", None) or getattr(bv, "arch", None)
    if target is None:
        return raw, raw, None
    try:
        from binaryninja.demangle import demangle_ms
        result = demangle_ms(target, raw)
        demangled_type, name = result
    except Exception:  # noqa: BLE001 - demangling is cosmetic; keep the raw name
        return raw, raw, None
    if isinstance(name, str):
        short = name
    elif isinstance(name, (list, tuple)):
        short = "::".join(str(part) for part in name)
    else:
        short = str(name)
    if not short or short == raw:
        return raw, raw, None
    full = short
    if demangled_type is not None:
        try:
            full = short + str(demangled_type.get_string_after_name())
        except Exception:  # noqa: BLE001
            full = short
            demangled_type = None
    return short, full, demangled_type


def _demangled_names(bv: Any, raw: str) -> Tuple[str, str]:
    short, full, _type = _demangle(bv, raw)
    return short, full


def _names_for(bv: Any, action: RenameAction) -> Tuple[str, str, str, Any]:
    """(short, full, raw, demangled type) of the symbol ``action`` defines; the import prefix is kept."""
    raw = loader_raw_name(action.new_name)
    prefix = action.prefix
    if prefix and raw.startswith(prefix) and raw[len(prefix):].startswith("?"):
        short, full, demangled_type = _demangle(bv, raw[len(prefix):])
        if short != raw[len(prefix):]:
            return prefix + short, prefix + full, raw, demangled_type
        return raw, raw, raw, None
    short, full, demangled_type = _demangle(bv, raw)
    return short, full, raw, demangled_type


def _renamed_symbol(bv: Any, symbol: Any, short: str, full: str, raw: str) -> Any:
    ordinal = getattr(symbol, "ordinal", 0)
    return bn.Symbol(symbol.type, symbol.address, short, full, raw, getattr(symbol, "binding", None),
                     getattr(symbol, "namespace", None), ordinal if isinstance(ordinal, int) else 0)


def _platform_libraries(bv: Any, module: str, file_names: Sequence[str]) -> List[Any]:
    platform = getattr(bv, "platform", None)
    getter = getattr(platform, "get_type_libraries_by_name", None)
    if not callable(getter):
        return []
    found: List[Any] = []
    for name in list(file_names) + [f"{module}.dll", module]:
        try:
            for library in getter(name) or []:
                if all(library is not other for other in found):
                    found.append(library)
        except Exception:  # noqa: BLE001
            continue
    return found


def _library_type(bv: Any, name: str, module: str, file_names: Sequence[str] = (),
                  attached_now: Optional[List[str]] = None) -> Tuple[Any, Any]:
    """(type, type library) that defines ``name``: the module's attached library first, then any attached
    one, then -- attaching it -- a platform library for the module that the view does not use yet.

    The name of every library attached here is appended to ``attached_now``.
    """
    try:
        attached = list(getattr(bv, "type_libraries", None) or [])
    except Exception:  # noqa: BLE001
        attached = []
    preferred = [lib for lib in attached if normalize_module_name(getattr(lib, "name", "")) == module]
    others = [lib for lib in attached if all(lib is not p for p in preferred)]
    # A mangled C++ name belongs to one module; looking for it in every other library only costs time.
    mangled = name.startswith("?")
    for library in preferred + ([] if mangled else others):
        found = _import_object(bv, name, library)
        if found[0] is not None:
            return found
    attached_names = {getattr(lib, "name", None) for lib in attached}
    for library in _platform_libraries(bv, module, file_names):
        if any(library is lib for lib in attached) or getattr(library, "name", None) in attached_names:
            continue
        try:
            defines = library.get_named_object(name) is not None
        except Exception:  # noqa: BLE001
            defines = False
        if not defines:
            continue
        try:
            bv.add_type_library(library)
        except Exception as exc:  # noqa: BLE001
            log("warn", f"could not attach type library {getattr(library, 'name', '?')}: {exc}")
            continue
        library_name = getattr(library, "name", None)
        if attached_now is not None and isinstance(library_name, str) and library_name not in attached_now:
            attached_now.append(library_name)
        attached.append(library)
        attached_names.add(library_name)
        found = _import_object(bv, name, library)
        if found[0] is not None:
            return found
    return (None, None) if mangled else _import_object(bv, name, None)


def _import_object(bv: Any, name: str, library: Any) -> Tuple[Any, Any]:
    try:
        found = bv.import_library_object(name, library) if library is not None else bv.import_library_object(name)
    except Exception:  # noqa: BLE001 - a lookup failure only means "no type"
        return None, None
    if isinstance(found, tuple):
        # Some API versions document a (TypeLibrary, Type) pair.
        if len(found) == 2:
            first, second = found
            return (second, first if first is not None else library) if second is not None else (None, None)
        found = found[-1] if found else None
    return (found, library) if found is not None else (None, None)


def _var_is_auto(var: Any) -> bool:
    """True for a data variable that analysis (not the user) created."""
    for attribute in ("auto_discovered", "auto"):
        value = getattr(var, attribute, None)
        if isinstance(value, bool):
            return value
    return False


_PREVIOUS_TYPES: Dict[Tuple[Any, int, str], Any] = {}
_PREVIOUS_TYPES_LIMIT = 200_000


def _remember_type(bv: Any, address: int, var_type: Any) -> None:
    if len(_PREVIOUS_TYPES) >= _PREVIOUS_TYPES_LIMIT:
        _PREVIOUS_TYPES.clear()
    _PREVIOUS_TYPES[(_view_key(bv), address, str(var_type))] = var_type


def _recall_type(bv: Any, address: int, text: str) -> Any:
    cached = _PREVIOUS_TYPES.get((_view_key(bv), address, text))
    if cached is not None:
        return cached
    parser = getattr(bv, "parse_type_string", None)
    if not callable(parser):
        return None
    try:
        parsed = parser(text)
    except Exception:  # noqa: BLE001 - not every type prints as parseable C
        return None
    return parsed[0] if isinstance(parsed, tuple) and parsed else parsed


def _apply_type(bv: Any, action: RenameAction, options: Options, demangled_type: Any,
                file_names: Sequence[str] = (), attached_now: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
    """Type the IAT slot (pointer) or extern symbol (the type itself); a record of what was done, or None."""
    if action.kind not in _DATA_KINDS:
        return None
    lookup = action.target or action.new_name
    found_type, library = _library_type(bv, lookup, action.module, file_names, attached_now)
    origin = f"type library {getattr(library, 'name', '')}".strip() if found_type is not None else ""
    if found_type is None and options.demangled_types and lookup.startswith("?") and demangled_type is not None:
        found_type, origin = demangled_type, "demangled name"
    if found_type is None:
        return None
    try:
        existing = bv.get_data_var_at(action.address)
    except Exception:  # noqa: BLE001
        existing = None
    if existing is not None and not _var_is_auto(existing):
        return None  # the user typed this already
    try:
        if action.kind == "ImportAddressSymbol":
            arch = getattr(bv, "arch", None)
            if arch is None:
                return None
            new_type = bn.Type.pointer(arch, found_type)
        else:
            new_type = found_type
        previous = str(existing.type) if existing is not None else None
        if existing is not None:
            _remember_type(bv, action.address, existing.type)
        bv.define_user_data_var(action.address, new_type)
    except Exception as exc:  # noqa: BLE001
        log("warn", f"could not apply the type of {action.new_name} at {action.address:#x}: {exc}")
        return None
    try:
        current = bv.get_data_var_at(action.address)
        applied = str(current.type) if current is not None else str(new_type)
    except Exception:  # noqa: BLE001
        applied = str(new_type)
    if library is not None:
        try:
            bv.record_imported_object_library(library, lookup, action.address)
        except Exception:  # noqa: BLE001 - bookkeeping only
            pass
    return {"applied": applied, "previous": previous, "from": origin}


def _add_comment(bv: Any, action: RenameAction) -> bool:
    try:
        current = bv.get_comment_at(action.address) or ""
    except Exception:  # noqa: BLE001
        current = ""
    if current and not current.startswith(COMMENT_PREFIX):
        return False  # never overwrite a comment the user wrote
    bv.set_comment_at(action.address, comment_for(action))
    return True


def _external_location(bv: Any, symbol: Any) -> Any:
    getter = getattr(bv, "get_external_location", None)
    if not callable(getter) or symbol is None:
        return None
    try:
        return getter(symbol)
    except Exception:  # noqa: BLE001 - optional API, or a symbol without a core handle
        return None


def _location_target(location: Any) -> Optional[str]:
    try:
        if getattr(location, "has_target_symbol", True) is False:
            return None
        value = location.target_symbol
    except Exception:  # noqa: BLE001
        return None
    return value if isinstance(value, str) else None


def _relink(bv: Any, record: Dict[str, Any], location: Any, raw: str) -> bool:
    """Point the external location of a renamed symbol at the resolved name (re-created for the new symbol)."""
    if location is None:
        return False
    new_symbol = _find_symbol(bv, record["kind"], record["address"], record.get("namespace", ""), raw)
    if new_symbol is None:
        return False
    previous = _location_target(location)
    try:
        current = _external_location(bv, new_symbol)
        if current is not None:
            current.target_symbol = raw
            mode = "updated"
        else:
            address = None
            if getattr(location, "has_target_address", False):
                address = location.target_address
            bv.add_external_location(new_symbol, location.library, raw, address, False)
            mode = "added"
    except Exception as exc:  # noqa: BLE001
        log("warn", f"could not update the external location of {raw} at {record['address']:#x}: {exc}")
        return False
    record["location"] = {"mode": mode, "target": previous}
    return True


_ABSENT = object()


def _query_metadata(bv: Any, key: str) -> Any:
    """The metadata stored under ``key``, or ``_ABSENT``."""
    try:
        return bv.query_metadata(key)
    except Exception:  # noqa: BLE001 - KeyError when absent
        return _ABSENT


def _parse_json_text(raw: Any) -> Any:
    if not isinstance(raw, str) or len(raw) > MAX_RECORDS_TEXT:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _load_json_metadata(bv: Any, key: str) -> Any:
    raw = _query_metadata(bv, key)
    return None if raw is _ABSENT else _parse_json_text(raw)


def _state(bv: Any) -> Tuple[Dict[str, Any], bool]:
    """(the stored parts of the per-view state, whether this build may write the state).

    ``STATE_KEY`` holds ``{"format": STATE_FORMAT, "version": 1, "renames": [...],
    "tags": [...], "type_libraries": [...]}``.  Without it, the three keys of
    earlier builds (version 0) are read.  A damaged state reads as empty.  A
    state of another version is neither read nor overwritten.
    """
    raw = _query_metadata(bv, STATE_KEY)
    if raw is _ABSENT:
        return {part: _load_json_metadata(bv, key) for part, key in _LEGACY_KEYS.items()}, True
    if isinstance(raw, str) and len(raw) > MAX_RECORDS_TEXT:
        # Too large to read safely, but not damaged: overwriting it would lose every revert record.
        log("warn", f"the per-view state {STATE_KEY} is larger than {MAX_RECORDS_TEXT} characters; it is "
                    f"neither read nor changed")
        return {}, False
    value = _parse_json_text(raw)
    if not isinstance(value, dict) or value.get("format") != STATE_FORMAT:
        return {}, True
    version = value.get("version")
    if isinstance(version, int) and not isinstance(version, bool) and version == STATE_VERSION:
        return {part: value.get(part) for part in _LEGACY_KEYS}, True
    log("warn", f"the per-view state {STATE_KEY} has version {str(version)[:16]!r}, which this version of "
                f"Ordinal Resolver does not know; it is neither read nor changed")
    return {}, False


def _valid_records(value: Any) -> List[Dict[str, Any]]:
    if not isinstance(value, list):
        return []
    valid = []
    for record in value:
        if (isinstance(record, dict) and isinstance(record.get("address"), int)
                and isinstance(record.get("new"), str) and isinstance(record.get("old"), str)
                and isinstance(record.get("kind"), str)):
            valid.append(record)
    return valid


def _valid_tags(value: Any) -> List[int]:
    if not isinstance(value, list):
        return []
    return sorted({a for a in value if isinstance(a, int) and not isinstance(a, bool) and a >= 0})


def _valid_libraries(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return sorted({name for name in value if isinstance(name, str) and name})


def _remove_metadata_if_present(bv: Any, key: str) -> None:
    if _query_metadata(bv, key) is _ABSENT:
        return
    try:
        bv.remove_metadata(key)
    except Exception:  # noqa: BLE001 - nothing stored after all
        pass


def _store_state(bv: Any, **parts: List[Any]) -> Optional[str]:
    """Replace ``parts`` ("renames", "tags", "type_libraries") of the per-view state, keeping the others.

    The state is written under ``STATE_KEY`` (removed when every part is
    empty), and the keys of earlier builds are removed, so the state lives in
    one place.  A state of another version is left as it is.  A state too
    large to be read back (``MAX_RECORDS_TEXT``) is not written: the stored
    one is kept and the returned text says why; None when the state was stored.
    """
    current, writable = _state(bv)
    if not writable:
        return None
    merged: Dict[str, List[Any]] = {
        "renames": _valid_records(current.get("renames")),
        "tags": _valid_tags(current.get("tags")),
        "type_libraries": _valid_libraries(current.get("type_libraries")),
    }
    merged.update(parts)
    if any(merged.values()):
        state = {"format": STATE_FORMAT, "version": STATE_VERSION}
        state.update(merged)
        text = json.dumps(state, sort_keys=True, separators=(",", ":"))
        if len(text) > MAX_RECORDS_TEXT:
            problem = (f"the per-view state would be {len(text)} characters, more than the {MAX_RECORDS_TEXT} "
                       f"that can be read back; it was not updated, so these changes cannot be reverted")
            log("error", problem)
            return problem
        bv.store_metadata(STATE_KEY, text)
    else:
        _remove_metadata_if_present(bv, STATE_KEY)
    for key in _LEGACY_KEYS.values():
        _remove_metadata_if_present(bv, key)
    return None


def _load_records(bv: Any) -> List[Dict[str, Any]]:
    return _valid_records(_state(bv)[0].get("renames"))


def count_records(bv: Any) -> int:
    """How many renames Ordinal Resolver has recorded in ``bv``."""
    return len(_load_records(bv))


def revertible(bv: Any) -> Tuple[int, int]:
    """(recorded renames, tagged addresses) that Revert would undo in ``bv``."""
    return len(_load_records(bv)), len(_load_tag_addresses(bv))


def _load_tag_addresses(bv: Any) -> List[int]:
    return _valid_tags(_state(bv)[0].get("tags"))


def _remove_tags(bv: Any, addresses: Sequence[int], errors: List[str]) -> int:
    remover = getattr(bv, "remove_user_data_tags_of_type", None)
    if not callable(remover):
        return 0
    removed = 0
    for address in addresses:
        try:
            remover(address, TAG_TYPE)
            removed += 1
        except Exception as exc:  # noqa: BLE001
            errors.append(f"tag at {address:#x}: {exc}")
    return removed


def _ensure_tag_type(bv: Any) -> bool:
    getter = getattr(bv, "get_tag_type", None)
    creator = getattr(bv, "create_tag_type", None)
    if not callable(getter) or not callable(creator):
        return False
    try:
        if getter(TAG_TYPE) is None:
            creator(TAG_TYPE, TAG_ICON)
        return True
    except Exception as exc:  # noqa: BLE001
        log("warn", f"could not create the tag type {TAG_TYPE!r}: {exc}")
        return False


def _wanted_tags(plan: RenamePlan, options: Options) -> Dict[int, List[str]]:
    """``address -> tag texts``: one tag per import that stays unresolved (none when tagging is off)."""
    wanted: Dict[int, List[str]] = {}
    if not options.add_tags:
        return wanted
    for row in group_unresolved(plan.unresolved):
        if row.address:
            wanted.setdefault(row.address, []).append(tag_text(row))
    return wanted


def _tags_in_place(bv: Any, wanted: Dict[int, List[str]]) -> bool:
    """True when the tags of the last run are exactly ``wanted``, so rewriting them would change nothing."""
    if sorted(wanted) != _load_tag_addresses(bv):
        return False
    for address, texts in wanted.items():
        try:
            tags = bv.get_tags_at(address, False)
            ours = sorted(t.data for t in tags if getattr(getattr(t, "type", None), "name", None) == TAG_TYPE)
        except Exception:  # noqa: BLE001 - unknown state: rewrite the tags
            return False
        if ours != sorted(texts):
            return False
    return True


def _retag(bv: Any, wanted: Dict[int, List[str]], result: ApplyResult) -> None:
    """Replace the tags of earlier runs with ``wanted``; tags that are already right are left alone."""
    if _tags_in_place(bv, wanted):
        result.tagged = len(wanted)
        return
    stale = _load_tag_addresses(bv)
    _remove_tags(bv, stale, result.errors)
    tagged: List[int] = []
    if wanted and _ensure_tag_type(bv):
        for address, texts in sorted(wanted.items()):
            for text in texts:
                try:
                    bv.add_tag(address, TAG_TYPE, text, True)
                except Exception as exc:  # noqa: BLE001
                    result.errors.append(f"tag at {address:#x}: {exc}")
                    continue
                tagged.append(address)
    result.tagged = len(set(tagged))
    if stale or tagged:
        problem = _store_state(bv, tags=sorted(set(tagged)))
        if problem:
            result.errors.append(problem)
        result.retagged = True


def _load_libraries(bv: Any) -> List[str]:
    return _valid_libraries(_state(bv)[0].get("type_libraries"))


def apply_plan(bv: Any, plan: RenamePlan, view_symbols: Sequence[ViewSymbol], options: Options,
               should_stop: Optional[Callable[[], bool]] = None) -> ApplyResult:
    """Rename (and optionally type, comment and relink) every planned symbol inside one undo group.

    Unresolved imports get a tag (``Options.add_tags``); tags of earlier runs
    are replaced.  With nothing to rename and the tags already right, the
    view is not touched at all (no undo step, no change to the database).
    Platform type libraries attached to type the imports are recorded.
    """
    index = {(vs.info.name, vs.info.address, vs.info.kind): vs.symbol for vs in view_symbols}
    result = ApplyResult()
    wanted = _wanted_tags(plan, options)
    if not plan.actions and _tags_in_place(bv, wanted):
        result.tagged = len(wanted)
        return result
    records = {(r["address"], r["kind"]): r for r in _load_records(bv)}
    file_names = import_file_names(bv) if options.apply_types else {}
    attached_now: List[str] = []
    with _undo_group(bv):
        for action in plan.actions:
            if should_stop is not None and should_stop():
                result.cancelled = True
                break
            result.attempted += 1
            key = action_key(action)
            symbol = index.get((action.old_name, action.address, action.kind))
            if symbol is None:
                message = f"{action.old_name} at {action.address:#x}: symbol no longer present"
                result.skipped.append(message)
                result.status[key] = "skipped: symbol no longer present"
                continue
            short, full, raw, demangled_type = _names_for(bv, action)
            location = _external_location(bv, symbol)
            try:
                bv.define_user_symbol(_renamed_symbol(bv, symbol, short, full, raw))
            except Exception as exc:  # noqa: BLE001 - keep going with the other symbols
                result.errors.append(f"{action.old_name} at {action.address:#x}: {exc}")
                result.status[key] = f"failed: {exc}"
                continue
            result.renamed += 1
            result.status[key] = STATUS_RENAMED
            namespace = getattr(symbol, "namespace", None)
            record: Dict[str, Any] = {
                "address": action.address, "kind": action.kind, "old": action.old_name, "new": raw,
                "module": action.module, "ordinal": action.ordinal,
                "namespace": "" if namespace is None else str(namespace),
            }
            if action.origin:
                record["source"] = action.origin
            previous = records.get((action.address, action.kind))
            if options.apply_types:
                typed = _apply_type(bv, action, options, demangled_type, file_names.get(action.module, ()),
                                    attached_now)
                if typed is not None:
                    record["typed"] = True
                    record["type"] = typed
                    result.typed += 1
                elif previous is not None and previous.get("old") == action.old_name and previous.get("typed"):
                    # A re-run over a still-typed slot: keep what the first run recorded.
                    record["typed"], record["type"] = True, previous.get("type")
            if options.add_comments and action.kind == "ImportAddressSymbol":
                try:
                    if _add_comment(bv, action):
                        record["commented"] = True
                        result.commented += 1
                except Exception as exc:  # noqa: BLE001
                    result.errors.append(f"comment at {action.address:#x}: {exc}")
            if _relink(bv, record, location, raw):
                result.relinked += 1
            records[(action.address, action.kind)] = record
        _retag(bv, wanted, result)
        changes: Dict[str, List[Any]] = {}
        if plan.actions:
            changes["renames"] = [records[key] for key in sorted(records)]
        if attached_now:
            result.attached_libraries = list(attached_now)
            changes["type_libraries"] = sorted(set(_load_libraries(bv)) | set(attached_now))
        if changes:
            problem = _store_state(bv, **changes)
            if problem:
                result.errors.append(problem)
    return result


def _already_renamed(bv: Any, records: Sequence[Dict[str, Any]]) -> int:
    return sum(1 for record in records if _current_user_symbol(bv, record) is not None)


def resolve_view(bv: Any, options: Options, *, dll_path: Optional[str] = None, dll_module: str = "",
                 allow_arch_mismatch: bool = False, dry_run: bool = False,
                 should_stop: Optional[Callable[[], bool]] = None,
                 progress: Optional[Callable[[str], None]] = None) -> Outcome:
    """Collect placeholders, load maps for their modules, plan, and (unless ``dry_run``) apply.

    ``should_stop`` is polled between the steps, while the maps load and
    between renames.  Cancelled before the rename step, the outcome has
    ``cancelled`` set and nothing was changed.
    """
    def report(text: str) -> None:
        if progress is not None:
            progress(text)

    def stopped() -> bool:
        return should_stop is not None and bool(should_stop())

    def cancelled() -> Outcome:
        return Outcome(RenamePlan((), (), 0), MapSources(), None, 0, cancelled=True)

    report("collecting import symbols")
    import_warnings: List[str] = []
    view_symbols = collect_import_symbols(bv, import_warnings)
    if stopped():
        return cancelled()
    records = _load_records(bv)
    ours = {(r["address"], r["kind"]) for r in records}
    infos = []
    for vs in view_symbols:
        info = vs.info
        if info.by_ordinal and (info.address, info.kind) in ours:
            # Renamed by this plugin from a source the user chose: not a name to second-guess.
            info = ImportSymbol(info.name, info.address, info.module_hint, info.ordinal_hint, info.kind, False)
        infos.append(info)
    modules = modules_of(infos)
    verify_modules = sorted({normalize_module_name(i.module_hint) for i in infos
                             if i.by_ordinal and normalize_module_name(i.module_hint)})
    report(f"loading ordinal maps for {len(modules)} module(s)")
    try:
        sources = load_maps(bv, modules, options, dll_path, dll_module=dll_module,
                            allow_arch_mismatch=allow_arch_mismatch, verify_modules=verify_modules,
                            should_stop=should_stop)
    except _Cancelled:
        return cancelled()
    sources.errors[:0] = import_warnings  # damaged import tables: some by-ordinal checks were not possible
    if stopped():
        return cancelled()
    plan = build_plan(infos, sources.maps, verify=sources.verify, rename_mismatched=options.rename_mismatched,
                      folded=options.folded)
    if stopped():
        return cancelled()
    already = _already_renamed(bv, records)
    if dry_run:
        return Outcome(plan, sources, None, already)
    report(f"renaming {len(plan.actions)} symbol(s)")
    applied = apply_plan(bv, plan, [ViewSymbol(info, vs.symbol) for info, vs in zip(infos, view_symbols)],
                         options, should_stop)
    if applied.renamed or applied.retagged:
        try:
            bv.update_analysis()
        except Exception:  # noqa: BLE001
            pass
    return Outcome(plan, sources, applied, already)


# ---------------------------------------------------------------------------------------------- reverting


def _find_symbol(bv: Any, kind: str, address: int, namespace: str, raw: Optional[str], *,
                 user: Optional[bool] = None) -> Any:
    """The symbol of ``kind`` at ``address`` (in ``namespace`` when given) named ``raw`` (any name when None)."""
    sym_type = getattr(bn.SymbolType, kind, None)
    if sym_type is None:
        return None
    queries: List[Tuple[Any, ...]] = [(sym_type, address, 1)]
    if namespace:
        queries.append((sym_type, address, 1, namespace))
    for arguments in queries:
        try:
            symbols = bv.get_symbols_of_type(*arguments)
        except Exception:  # noqa: BLE001
            continue
        for symbol in symbols:
            if getattr(symbol, "address", None) != address:
                continue
            if raw is not None and _raw_name(symbol) != raw:
                continue
            if user is not None and (getattr(symbol, "auto", True) is False) != user:
                continue
            if namespace and str(getattr(symbol, "namespace", "")) not in (namespace, ""):
                continue
            return symbol
    return None


def _current_user_symbol(bv: Any, record: Dict[str, Any]) -> Any:
    return _find_symbol(bv, record["kind"], record["address"], record.get("namespace", ""), record["new"], user=True)


def _describe(record: Dict[str, Any]) -> str:
    return f"{record['new']} at {record['address']:#x} ({record['kind']})"


def _revert_type(bv: Any, record: Dict[str, Any], result: RevertResult) -> None:
    address = record["address"]
    info = record.get("type")
    current = bv.get_data_var_at(address)
    if not isinstance(info, dict) or not isinstance(info.get("applied"), str):
        # A record without type details (written by an earlier build): remove the user type, as that build did.
        if current is not None and not _var_is_auto(current):
            bv.undefine_user_data_var(address)
            result.types_restored += 1
        return
    if current is None:
        return
    if _var_is_auto(current) or str(current.type) != info["applied"]:
        result.types_kept += 1
        return
    bv.undefine_user_data_var(address)
    previous = info.get("previous")
    if isinstance(previous, str):
        restored = _recall_type(bv, address, previous)
        if restored is None:
            result.errors.append(f"could not re-create the original type {previous!r} at {address:#x}")
        else:
            bv.define_data_var(address, restored)
    result.types_restored += 1


def _revert_location_before(bv: Any, record: Dict[str, Any], symbol: Any) -> None:
    info = record.get("location")
    if isinstance(info, dict) and info.get("mode") == "added":
        remover = getattr(bv, "remove_external_location", None)
        if callable(remover):
            remover(symbol)


def _revert_location_after(bv: Any, record: Dict[str, Any], result: RevertResult) -> None:
    info = record.get("location")
    if not isinstance(info, dict) or info.get("mode") not in ("added", "updated"):
        return
    if info.get("mode") == "updated":
        restored = _find_symbol(bv, record["kind"], record["address"], record.get("namespace", ""), record["old"])
        location = _external_location(bv, restored)
        if location is not None:
            target = info.get("target")
            location.target_symbol = target if isinstance(target, str) else None
    result.links_restored += 1


def _still_attached(bv: Any, names: Sequence[str]) -> List[str]:
    """The recorded type libraries the view still uses (all of them when the view cannot tell)."""
    try:
        current = {getattr(lib, "name", None) for lib in (bv.type_libraries or [])}
    except Exception:  # noqa: BLE001
        return list(names)
    return [name for name in names if name in current]


def revert(bv: Any, *, should_stop: Optional[Callable[[], bool]] = None,
           progress: Optional[Callable[[str], None]] = None) -> RevertResult:
    """Remove every rename (and the types, comments, tags and links added with it) recorded in the view.

    Symbols and types changed after the rename are left alone and reported.
    Type libraries attached while typing stay attached (the API offers no way
    to detach one) and are listed in ``RevertResult.libraries_kept``.

    ``should_stop`` is polled before each record.  When it returns True the
    revert ends there with ``cancelled`` set: what was done stays done (one
    undo step), and the records not reached, the tags and the type-library
    list stay stored, so a second revert finishes the job.  ``progress``
    receives "reverting n of N" texts.  Without either, the hooks installed
    with :func:`task_hooks` for ``bv`` are used.
    """
    if should_stop is None and progress is None:
        should_stop, progress = _task_hooks_of(bv)
    result = RevertResult()
    records = _load_records(bv)
    tags = _load_tag_addresses(bv)
    libraries = _load_libraries(bv)
    result.total = len(records)
    if not records and not tags and not libraries:
        return result
    with _undo_group(bv):
        for index, record in enumerate(reversed(records)):
            if should_stop is not None and should_stop():
                result.cancelled = True
                break
            if progress is not None and (index % 25 == 0 or index + 1 == len(records)):
                progress(f"reverting {index + 1} of {len(records)} rename(s)")
            result.attempted = index + 1
            try:
                symbol = _current_user_symbol(bv, record)
                if symbol is None:
                    other = _find_symbol(bv, record["kind"], record["address"], record.get("namespace", ""), None,
                                         user=True)
                    if other is not None:
                        result.changed += 1
                        result.changed_items.append(f"{_describe(record)} is now called {_raw_name(other)}")
                        continue
                    result.missing += 1
                    result.missing_items.append(_describe(record))
                else:
                    _revert_location_before(bv, record, symbol)
                    bv.undefine_user_symbol(symbol)
                    result.restored += 1
                    _revert_location_after(bv, record, result)
                if record.get("typed"):
                    _revert_type(bv, record, result)
                if record.get("commented"):
                    if (bv.get_comment_at(record["address"]) or "").startswith(COMMENT_PREFIX):
                        bv.set_comment_at(record["address"], "")
                        result.comments_removed += 1
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"{record['new']} at {record['address']:#x}: {exc}")
        if result.cancelled:
            if result.attempted:
                # The records are reverted newest first, so the ones not reached are the oldest.
                problem = _store_state(bv, renames=records[:len(records) - result.attempted])
                if problem is not None:
                    result.errors.append(problem)
        else:
            result.tags_removed = _remove_tags(bv, tags, result.errors)
            result.libraries_kept = _still_attached(bv, libraries)
            _store_state(bv, renames=[], tags=[], type_libraries=[])
    try:
        bv.update_analysis()
    except Exception:  # noqa: BLE001
        pass
    return result


# ---------------------------------------------------------------------------------------------- map export


@dataclass(frozen=True)
class ExportSummary:
    """What :func:`export_map` wrote."""

    path: str
    modules: Tuple[str, ...]
    arches: Tuple[str, ...]
    entries: int
    candidates: int
    pdb: str = ""  #: the program database used to name ordinal-only exports
    unnamed: int = 0  #: ordinal-only exports that stayed without a name
    #: Data that could not be read (damaged tables, a truncated PDB, capped candidates); also logged at warn level.
    warnings: Tuple[str, ...] = ()


def _pdb_identity(data: bytes) -> PdbInfo:
    """GUID and ages of a program database (from its stream headers only; no public symbols)."""
    guid, age, info_age = read_pdb_identity(data)
    return PdbInfo(guid, age, info_age, ())


def find_matching_pdb(dll_path: str) -> Tuple[Optional[CodeView], Optional[str]]:
    """(CodeView record of the DLL, path of a matching PDB next to it or None).

    Only the GUID and ages of a candidate PDB are read here; its public
    symbols are parsed once, by :func:`export_map`.
    """
    try:
        data = read_limited(dll_path, MAX_DLL_BYTES)
        codeview = read_codeview(data)
    except (OSError, ParseError):
        return None, None
    if codeview is None:
        return None, None
    directory = os.path.dirname(os.path.abspath(dll_path))
    stem = os.path.splitext(os.path.basename(dll_path))[0]
    for name in dict.fromkeys([codeview.pdb_basename, f"{stem}.pdb"]):
        # The CodeView name comes from the file: a drive-relative name ("D:evil.pdb"), a stream name
        # ("x.pdb:s") or ".." must not lead outside the DLL's directory.
        if not name or name in (".", "..") or ":" in name or not name.isprintable():
            continue
        candidate = os.path.join(directory, name)
        if os.path.dirname(os.path.abspath(candidate)) != directory or not os.path.isfile(candidate):
            continue
        try:
            if pdb_matches(codeview, _pdb_identity(read_limited(candidate, MAX_PDB_BYTES))):
                return codeview, candidate
        except (OSError, ParseError):
            continue
    return codeview, None


def unnamed_exports(directory: ExportDirectory) -> int:
    """Ordinal-only exports with code in the DLL that its export table cannot name (a PDB can)."""
    named = {ordinal for ordinal, _name in table_from_export_directory(directory, "dll").ordinals}
    return len({e.ordinal for e in directory.entries if e.name is None and not e.is_forwarder} - named)


def dll_pdb_status(dll_path: str) -> Tuple[int, Optional[CodeView], Optional[str]]:
    """(unnamed ordinal-only exports, CodeView record, matching PDB next to the DLL) of a DLL; (0, None, None)
    for anything that is not a readable PE image."""
    try:
        data = read_limited(dll_path, MAX_DLL_BYTES)
        if data[:2] != b"MZ":
            return 0, None, None
        unnamed = unnamed_exports(parse_export_directory(data))
    except (OSError, ParseError):
        return 0, None, None
    if not unnamed:
        return 0, None, None
    codeview, pdb = find_matching_pdb(dll_path)
    return unnamed, codeview, pdb


def export_map(source_path: str, out_path: str, *, pdb_path: Optional[str] = None,
               should_stop: Optional[Callable[[], bool]] = None,
               progress: Optional[Callable[[str], None]] = None) -> ExportSummary:
    """Write the ordinals of a DLL (optionally named further by its PDB), import library or .def as a map file.

    The PDB's GUID and age are checked before its public symbols are parsed;
    ``should_stop`` is polled while they are, and a stop raises
    ``ParseError("cancelled")`` before anything is written.  ``progress``
    receives a text for each step (reading the file, reading the PDB,
    writing the map).
    """
    def report(text: str) -> None:
        if progress is not None:
            progress(text)

    base = os.path.basename(source_path)
    report(f"reading {base}")
    data = read_limited(source_path, MAX_DLL_BYTES)
    pdb_used = ""
    unnamed = 0
    warnings: List[str] = []
    if data[:2] == b"MZ":
        directory = parse_export_directory(data)
        warnings += _dll_warnings(base, directory)
        table = table_from_export_directory(directory, base, source=f"named exports of {base}")
        if pdb_path:
            codeview = read_codeview(data)
            if codeview is None:
                raise ParseError(f"{base} has no CodeView record, so no PDB can be matched to it")
            pdb_data = read_limited(pdb_path, MAX_PDB_BYTES)
            identity = _pdb_identity(pdb_data)
            if not pdb_matches(codeview, identity):
                raise ParseError(f"{os.path.basename(pdb_path)} does not belong to {base} (GUID/age "
                                 f"{identity.guid.hex.upper()}{identity.age:X}, expected {codeview.signature})")
            pdb_name = os.path.basename(pdb_path)
            report(f"reading the public symbols of {pdb_name}")
            pdb = read_pdb(pdb_data, should_stop=should_stop)
            del pdb_data
            if pdb.truncated_at is not None:
                warnings.append(f"{pdb_name}: malformed symbol record at offset {pdb.truncated_at}; it holds at least "
                                f"{len(pdb.publics)} public symbol(s), those after the damage were not read")
            over_cap: Dict[int, int] = {}
            table = table_with_pdb(table, directory, pdb, f"exports of {base} named with {pdb_name}", over_cap)
            kept = {ordinal for ordinal, _name in table.ordinals}
            for ordinal, count in sorted(over_cap.items()):
                if ordinal not in kept:
                    warnings.append(f"{pdb_name}: ordinal {ordinal} has at least {count} folded public symbols "
                                    f"(more than {MAX_CANDIDATES}); not recorded")
            pdb_used = pdb_path
        named = {ordinal for ordinal, _name in table.ordinals} | {ordinal for ordinal, _names in table.candidates}
        unnamed = len({e.ordinal for e in directory.entries if e.name is None and not e.is_forwarder} - named)
        document = MapDocument.create([table], f"exported by Ordinal Resolver from {base}")
    elif is_import_library(data) or base.lower().endswith(".def"):
        document = load_map_source(source_path, warnings)
        document = MapDocument.create(document.tables, f"exported by Ordinal Resolver from {base}")
    else:
        raise ParseError(f"{base} is neither a PE image, an import library nor a module-definition file")
    report(f"writing {os.path.basename(out_path)}")
    try:
        save_map_file(out_path, document)
    finally:
        _forget_cached_source(out_path)
    _warn_all(warnings)
    return ExportSummary(out_path, tuple(t.module for t in document.tables), tuple(t.arch for t in document.tables),
                         document.entry_count(), document.candidate_count(), pdb_used, unnamed, tuple(warnings))


def export_map_from_dll(dll_path: str, out_path: str) -> Tuple[int, str]:
    """Write the named exports of a DLL as an ordinal map file; returns (entries, module)."""
    summary = export_map(dll_path, out_path)
    return summary.entries, summary.modules[0]
