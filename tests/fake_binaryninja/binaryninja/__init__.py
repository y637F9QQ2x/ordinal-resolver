"""Offline stand-in for the parts of the Binary Ninja Python API used by Ordinal Resolver (tests only).

Signatures follow the real API (Binary Ninja 6.0 Python sources; see
test_fake_api_conformance.py), so a wrong argument list fails here just as it
would in the product.  Module-level lists record what the plugin did and
``_reset_all()`` clears all shared state between tests.

Symbol semantics mirror the core: ``Symbol.name`` is the *raw* name, and a
user symbol hides the auto symbols at the same address and namespace until it
is undefined again.
"""

from __future__ import annotations

import copy
import enum
import json
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

# ----------------------------------------------------------------------------------------- enums (real values)


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


# ----------------------------------------------------------------------------------------- recorders

LOG: List[Tuple[str, str, str]] = []  # (level, text, logger)
MESSAGES: List[Tuple[str, str, Any, Any]] = []
REPORTS: List[Tuple[Any, str, str, str]] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[Tuple[str, tuple]] = []
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()
    BinaryViewType.initial_analysis_callbacks = []
    from . import demangle as _demangle
    _demangle.DEMANGLED.clear()


# ----------------------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))

    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# ----------------------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# ----------------------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings shared by every instance; values are kept per (key, resource).

    Like the real schema, a setting may list deprecated keys under ``"aliases"``.
    As Binary Ninja 6.0 does, registering such a setting moves a value stored
    under an alias (for example in a settings file written by an older plugin
    version, see :meth:`load_stored`) to the new key, unless the new key already
    has one; a value loaded after the registration under an alias is stored
    under the new key too.
    """

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[Tuple[str, Any], Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    @classmethod
    def load_stored(cls, key: str, value: Any, resource: Any = None) -> None:
        """Test helper (not in the real API): a value as a settings file or database holds it, under any key,
        registered or not -- for example a key of an older plugin version."""
        for registered, props in cls._schema.items():
            if key in props.get("aliases", []):
                key = registered
                break
        cls._values[(key, cls._resource_id(resource))] = copy.deepcopy(value)

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if "." not in key or group not in self._groups:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if props["type"] == "array" and props.get("elementType") != "string":
            raise ValueError(f"array setting {key} needs elementType 'string'")
        aliases = props.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) and "." in a and a != key for a in aliases):
            raise ValueError(f"setting {key} has invalid aliases")
        self._schema[key] = props
        for alias in aliases:
            for stored, scope in [k for k in self._values if k[0] == alias]:
                value = self._values.pop((stored, scope))
                self._values.setdefault((key, scope), value)
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return copy.deepcopy(self._values[(key, scope)])
        return copy.deepcopy(props.get("default"))

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, resource, "array") or [])

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def set_string_list(self, key: str, value: Sequence[str], resource: Any = None,
                        scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value), resource, "array")


# ----------------------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._fake_progress = initial_progress_text
        self.progress_history: List[str] = [initial_progress_text]
        self.can_cancel = can_cancel
        self._fake_cancelled = False
        self._fake_finished = False

    @property
    def progress(self) -> str:
        return self._fake_progress

    @progress.setter
    def progress(self, value: Any) -> None:
        self._fake_progress = str(value)
        self.progress_history.append(self._fake_progress)

    @property
    def finished(self) -> bool:
        return self._fake_finished

    def finish(self) -> None:
        self._fake_finished = True

    @property
    def cancelled(self) -> bool:
        return self._fake_cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self.cancel()

    def cancel(self) -> None:
        self._fake_cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# ----------------------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("get_directory_name_input", (prompt, default_name))


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input", (prompt, title, list(choices)))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    """Records the box; answers with a queued response, else OK (or Yes for a Yes/No box)."""
    MESSAGES.append((title, text, buttons, icon))
    default = (MessageBoxButtonResult.OKButton if buttons == MessageBoxButtonSet.OKButtonSet
               else MessageBoxButtonResult.YesButton)
    return _answer("show_message_box", (title, text, buttons, icon), default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((None, title, contents, contents))


# ----------------------------------------------------------------------------------------- names and types


class QualifiedName:
    def __init__(self, name: Any = None, join: str = "::") -> None:
        if isinstance(name, QualifiedName):
            parts = list(name.name)
        elif isinstance(name, str):
            parts = [name]
        elif isinstance(name, (list, tuple)):
            parts = [str(p) for p in name]
        elif name is None:
            parts = []
        else:
            raise TypeError(f"cannot make a name from {type(name).__name__}")
        self.name: List[str] = parts
        self.join = join

    def __str__(self) -> str:
        return self.join.join(self.name)

    def __repr__(self) -> str:
        return repr(str(self))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return str(self) == other
        if isinstance(other, QualifiedName):
            return self.name == other.name
        return NotImplemented

    def __hash__(self) -> int:
        return hash(str(self))


class NameSpace(QualifiedName):
    pass


INTERNAL_NAMESPACE = "BNINTERNALNAMESPACE"
EXTERNAL_NAMESPACE = "BNEXTERNALNAMESPACE"


class Type:
    """Minimal immutable type: a text plus what Binary Ninja prints after a name."""

    def __init__(self, text: str, after_name: str = "") -> None:
        self.text = text
        self.after_name = after_name

    def immutable_copy(self) -> "Type":
        return self

    def get_string_after_name(self, platform: Any = None) -> str:
        return self.after_name

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"<type: {self.text}>"

    @staticmethod
    def pointer(arch: Any, type: "Type", const: Any = False, volatile: Any = False, ref_type: Any = None,
                width: Optional[int] = None) -> "PointerType":
        if arch is None and width is None:
            raise ValueError("Must specify either an architecture or a width to create a pointer")
        if not isinstance(type, Type):
            raise TypeError("pointer target must be a Type")
        return PointerType(type, width if width is not None else arch.address_size)


class PointerType(Type):
    def __init__(self, target: Type, width: int) -> None:
        super().__init__(f"{target.text}*", "")
        self.target = target
        self.width = width


class Architecture:
    def __init__(self, name: str, address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class TypeLibrary:
    def __init__(self, name: str, objects: Optional[Dict[str, Type]] = None,
                 metadata: Optional[Dict[str, Any]] = None) -> None:
        self.name = name
        self.named_objects: Dict[str, Type] = dict(objects or {})
        self._metadata = dict(metadata or {})

    def get_named_object(self, name: Any) -> Optional[Type]:
        return self.named_objects.get(str(name))

    def query_metadata(self, key: str) -> Any:
        return self._metadata.get(key)


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None,
                 type_libraries: Sequence[TypeLibrary] = ()) -> None:
        self.name = name
        self.arch = arch
        self.type_libraries = list(type_libraries)

    def get_type_libraries_by_name(self, name: str) -> List[TypeLibrary]:
        return [lib for lib in self.type_libraries if lib.name == name]


class Symbol:
    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        if not isinstance(sym_type, SymbolType):
            raise TypeError("sym_type must be a SymbolType")
        if not isinstance(addr, int) or not isinstance(short_name, str):
            raise TypeError("Symbol needs an int address and a str name")
        if full_name is None:
            full_name = short_name
        if raw_name is None:
            raw_name = full_name
        if binding is None:
            binding = SymbolBinding.NoBinding
        if namespace is None:
            namespace = NameSpace(INTERNAL_NAMESPACE)
        elif not isinstance(namespace, NameSpace):
            namespace = NameSpace(namespace)
        self._type = sym_type
        self._address = addr
        self._short_name = short_name
        self._full_name = full_name
        self._raw_name = raw_name
        self._binding = SymbolBinding(binding)
        self._namespace = namespace
        self._ordinal = int(ordinal)
        self.auto = False

    type = property(lambda self: self._type)
    address = property(lambda self: self._address)
    name = property(lambda self: self._raw_name)  # the real API returns the raw name here
    raw_name = property(lambda self: self._raw_name)
    short_name = property(lambda self: self._short_name)
    full_name = property(lambda self: self._full_name)
    binding = property(lambda self: self._binding)
    namespace = property(lambda self: self._namespace)
    ordinal = property(lambda self: self._ordinal)

    def __repr__(self) -> str:
        return f"<{self.type.name}: \"{self.full_name}\" @ {self.address:#x}{' (auto)' if self.auto else ''}>"


class DataVariable:
    """Like the real ``CoreDataVariable``: ``address``, ``type`` and ``auto_discovered`` (there is no ``auto``)."""

    def __init__(self, address: int, var_type: Type, auto_discovered: bool) -> None:
        self._address = address
        self._type = var_type
        self._auto_discovered = auto_discovered

    address = property(lambda self: self._address)
    type = property(lambda self: self._type)
    auto_discovered = property(lambda self: self._auto_discovered)

    def __repr__(self) -> str:
        return f"<var {self.address:#x}: {self.type}>"


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class ProjectFile:
    def __init__(self, name: str, path_on_disk: str) -> None:
        self.name = name
        self._path = path_on_disk

    @property
    def path_on_disk(self) -> str:
        return self._path


class Project:
    def __init__(self, files: Sequence[ProjectFile] = ()) -> None:
        self.files = list(files)


class ExternalLibrary:
    def __init__(self, name: str, backing_file: Optional[ProjectFile] = None) -> None:
        self.name = name
        self.backing_file = backing_file


class ExternalLocation:
    def __init__(self, source_symbol: "Symbol", library: Optional[ExternalLibrary], target_symbol: Optional[str],
                 target_address: Optional[int]) -> None:
        self.source_symbol = source_symbol
        self.library = library
        self._target_symbol = target_symbol
        self._target_address = target_address

    @property
    def has_target_symbol(self) -> bool:
        return self._target_symbol is not None

    @property
    def has_target_address(self) -> bool:
        return self._target_address is not None

    @property
    def target_symbol(self) -> Optional[str]:
        return self._target_symbol

    @target_symbol.setter
    def target_symbol(self, value: Optional[str]) -> None:
        if value is None and self._target_address is None:
            raise ValueError("External locations must have a target address and/or symbol")
        self._target_symbol = value

    @property
    def target_address(self) -> Optional[int]:
        return self._target_address


class BinaryViewType:
    """Only the global event registration the plugin uses."""

    initial_analysis_callbacks: List[Callable[[Any], None]] = []

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable[[Any], None]) -> None:
        BinaryViewType.initial_analysis_callbacks.append(callback)


class Segment:
    def __init__(self, start: int, length: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentContainsData) -> None:
        self.start = start
        self.length = length
        self.flags = int(flags)

    @property
    def end(self) -> int:
        return self.start + self.length

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.semantics = semantics

    @property
    def end(self) -> int:
        return self.start + self.length


_SESSIONS = [0]


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.original_filename = filename
        _SESSIONS[0] += 1
        self.session_id = _SESSIONS[0]
        self.project: Optional[Project] = None


class Function:
    def __init__(self, view: "BinaryView", start: int, name: Optional[str] = None) -> None:
        self.view = view
        self.start = start
        self._symbol = Symbol(SymbolType.FunctionSymbol, start, name or f"sub_{start:x}")
        self._symbol.auto = True

    @property
    def symbol(self) -> Symbol:
        return self.view.get_symbol_at(self.start) or self._symbol

    @property
    def name(self) -> str:
        return self.symbol.name


_METADATA_TYPES = (str, int, float, bool, bytes)


def _check_metadata(value: Any) -> None:
    if value is None or isinstance(value, _METADATA_TYPES):
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionaries need string keys")
            _check_metadata(item)
        return
    raise ValueError(f"{type(value).__name__} cannot be stored as metadata")


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView the plugin uses (plus test helpers)."""

    def __init__(self, data: bytes = b"", *, start: int = 0x400000, arch: Optional[str] = "x86",
                 platform: Optional[str] = None, view_type: str = "PE", filename: str = "sample.exe",
                 type_libraries: Sequence[TypeLibrary] = (), segments: Optional[Sequence[Segment]] = None,
                 sections: Optional[Sequence[Section]] = None, raw: Optional[bytes] = None) -> None:
        self._data = bytearray(data)
        #: ``address -> (size, value)``: what the loader's relocations make ``read`` return there.
        self._relocations: Dict[int, Tuple[int, int]] = {}
        #: The Raw view the file was loaded from (``raw`` bytes at address 0), like the real ``parent_view``.
        self._parent: Optional["BinaryView"] = None
        if raw is not None:
            self._parent = BinaryView(raw, start=0, arch=None, view_type="Raw", filename=filename)
        self._start = start
        address_size = 4 if arch in ("x86", "armv7", "thumb2") else 8
        self.arch = Architecture(arch, address_size) if arch else None
        if platform is None and arch:
            platform = f"windows-{arch}"
        self.platform = Platform(platform, self.arch, type_libraries) if platform else None
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.segments = list(segments) if segments is not None else [Segment(start, len(self._data))]
        self.sections: Dict[str, Section] = {s.name: s for s in (sections or ())}
        self.functions: List[Function] = []
        self.type_libraries = list(type_libraries)
        self.imported_objects: Dict[int, Tuple[TypeLibrary, str]] = {}
        self._auto_symbols: List[Symbol] = []
        self._user_symbols: Dict[Tuple[int, str], Symbol] = {}
        self._comments: Dict[int, str] = {}
        self._data_vars: Dict[int, DataVariable] = {}
        self._metadata: Dict[str, Any] = {}
        self._tag_types: Dict[str, TagType] = {}
        self._tags: Dict[int, List[Tuple[Tag, bool]]] = {}
        self._external_libraries: Dict[str, ExternalLibrary] = {}
        self._external_locations: Dict[Any, ExternalLocation] = {}
        #: How external locations are keyed: "symbol" (type, address, namespace and raw name) or "address".
        self.location_key = "symbol"
        self.undo_groups = 0
        self.reverted_groups = 0
        self.analysis_updates = 0
        self.open_undo: Optional[str] = None
        self.mutations: List[Tuple[str, Any]] = []

    # -- bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, addr: int, length: int) -> bytes:
        """The view's bytes, with every relocation applied (the real view reads relocated values)."""
        low = max(addr, self._start) - self._start
        high = min(addr + length, self.end) - self._start
        if high <= low:
            return b""
        data = bytearray(self._data[low:high])
        for where, (size, value) in self._relocations.items():
            patched = value.to_bytes(size, "little")
            for index in range(size):
                offset = where + index - self._start - low
                if 0 <= offset < len(data):
                    data[offset] = patched[index]
        return bytes(data)

    def add_relocation(self, addr: int, size: int, value: int) -> None:
        """Test helper: what a loader's relocation does (reads at ``addr`` return ``value``)."""
        self._relocations[addr] = (size, value)

    def range_contains_relocation(self, addr: int, size: int) -> bool:
        return any(where < addr + size and addr < where + width for where, (width, _v) in self._relocations.items())

    @property
    def parent_view(self) -> Optional["BinaryView"]:
        return self._parent

    @property
    def image_base(self) -> int:
        return self._start

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        if addr < self._start or addr + len(data) > self.end:
            return 0
        offset = addr - self._start
        self._data[offset:offset + len(data)] = data
        self.mutations.append(("write", addr))
        return len(data)

    def get_section_by_name(self, name: str) -> Optional[Section]:
        return self.sections.get(name)

    def get_sections_at(self, addr: int) -> List[Section]:
        return [s for s in self.sections.values() if s.start <= addr < s.end]

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((s for s in self.segments if addr in s), None)

    # -- functions
    def add_function(self, addr: int, plat: Any = None, auto_discovered: bool = False) -> Function:
        function = Function(self, addr)
        self.functions.append(function)
        return function

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    # -- namespaces
    @staticmethod
    def internal_namespace() -> NameSpace:
        return NameSpace(INTERNAL_NAMESPACE)

    @staticmethod
    def external_namespace() -> NameSpace:
        return NameSpace(EXTERNAL_NAMESPACE)

    @property
    def namespaces(self) -> List[NameSpace]:
        seen = {str(s.namespace): s.namespace for s in self._auto_symbols + list(self._user_symbols.values())}
        return [seen[key] for key in sorted(seen)]

    # -- symbols
    def add_auto_symbol(self, sym: Symbol) -> Symbol:
        """Test helper: what a loader's define_auto_symbol does."""
        sym.auto = True
        self._auto_symbols.append(sym)
        return sym

    def define_auto_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("define_auto_symbol needs a Symbol")
        self.add_auto_symbol(sym)

    def define_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("define_user_symbol needs a Symbol")
        sym.auto = False
        self._user_symbols[(sym.address, str(sym.namespace))] = sym
        self.mutations.append(("define_user_symbol", sym.address))

    def undefine_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("undefine_user_symbol needs a Symbol")
        key = (sym.address, str(sym.namespace))
        if self._user_symbols.get(key) is sym:
            del self._user_symbols[key]
            self.mutations.append(("undefine_user_symbol", sym.address))

    def _effective_symbols(self) -> List[Symbol]:
        hidden = set(self._user_symbols)
        symbols = [s for s in self._auto_symbols if (s.address, str(s.namespace)) not in hidden]
        symbols.extend(self._user_symbols.values())
        return sorted(symbols, key=lambda s: (s.address, int(s.type), s.raw_name))

    @staticmethod
    def _namespace_matches(sym: Symbol, namespace: Any) -> bool:
        return namespace is None or str(sym.namespace) == str(namespace)

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[Symbol]:
        symbols = [s for s in self._effective_symbols() if self._namespace_matches(s, namespace)]
        if start is None:
            return symbols
        end = start + (1 if length is None else length)
        return [s for s in symbols if start <= s.address < end]

    def get_symbols_of_type(self, sym_type: Any, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[Symbol]:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        if start is not None and length is None:
            raise Exception("Length must be provided if start is present")
        symbols = [s for s in self._effective_symbols() if s.type == sym_type and self._namespace_matches(s, namespace)]
        if start is not None:
            symbols = [s for s in symbols if start <= s.address < start + length]
        return symbols

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        found = [s for s in self._effective_symbols() if s.address == addr and self._namespace_matches(s, namespace)]
        return found[0] if found else None

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        return [s for s in self._effective_symbols() if s.name == name and self._namespace_matches(s, namespace)]

    @property
    def symbols(self) -> Dict[str, List[Symbol]]:
        result: Dict[str, List[Symbol]] = {}
        for sym in self._effective_symbols():
            result.setdefault(sym.name, []).append(sym)
        return result

    @property
    def project(self) -> Optional[Project]:
        return self.file.project

    # -- data variables
    def define_data_var(self, addr: int, var_type: Any, name: Any = None) -> None:
        if isinstance(var_type, str):
            var_type = Type(var_type)
        if not isinstance(var_type, Type):
            raise TypeError("var_type must be a Type")
        self._data_vars[addr] = DataVariable(addr, var_type.immutable_copy(), True)
        self.mutations.append(("define_data_var", addr))

    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        if not isinstance(text, str) or not text.strip() or "<unparseable>" in text:
            raise SyntaxError(f"cannot parse {text!r}")
        return Type(text), QualifiedName("")

    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> Optional[DataVariable]:
        if isinstance(var_type, str):
            var_type = Type(var_type)
        if not isinstance(var_type, Type):
            raise TypeError("var_type must be a Type")
        self._data_vars[addr] = DataVariable(addr, var_type.immutable_copy(), False)
        self.mutations.append(("define_user_data_var", addr))
        if name is not None:
            self.define_user_symbol(name if isinstance(name, Symbol) else Symbol(SymbolType.DataSymbol, addr, name))
        return self._data_vars[addr]

    def undefine_user_data_var(self, addr: int) -> None:
        var = self._data_vars.get(addr)
        if var is not None and not var.auto_discovered:
            del self._data_vars[addr]
            self.mutations.append(("undefine_user_data_var", addr))

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self._data_vars.get(addr)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if not isinstance(comment, str):
            raise TypeError("comment must be a str")
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)
        self.mutations.append(("comment", addr))

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self._comments)

    # -- metadata
    def store_metadata(self, key: str, md: Any, flags: Any = MetadataStoreFlag.MetadataStorePersistent,
                       isAuto: Optional[bool] = None) -> None:
        if not isinstance(key, str):
            raise TypeError("metadata keys are strings")
        _check_metadata(md)
        self._metadata[key] = copy.deepcopy(md)
        self.mutations.append(("store_metadata", key))

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return copy.deepcopy(self._metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self._metadata.get(key, default))

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)
        self.mutations.append(("remove_metadata", key))

    @property
    def metadata(self) -> Dict[str, Any]:
        return copy.deepcopy(self._metadata)

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return  # the real API silently ignores unknown tag types
        self._tags.setdefault(addr, []).append((Tag(tag_type, data), user))
        self.mutations.append(("add_tag", addr))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return [tag for tag, user in self._tags.get(addr, []) if auto is None or auto != user]

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        kept = [(tag, user) for tag, user in self._tags.get(addr, []) if not (user and tag.type.name == tag_type)]
        if kept:
            self._tags[addr] = kept
        else:
            self._tags.pop(addr, None)
        self.mutations.append(("remove_tags", addr))

    # -- external libraries and locations
    def add_external_library(self, name: str, backing_file: Optional[ProjectFile] = None,
                             auto: bool = False) -> ExternalLibrary:
        library = ExternalLibrary(name, backing_file)
        self._external_libraries[name] = library
        return library

    def get_external_library(self, name: str) -> Optional[ExternalLibrary]:
        return self._external_libraries.get(name)

    def get_external_libraries(self) -> List[ExternalLibrary]:
        return list(self._external_libraries.values())

    def _location_key(self, symbol: Symbol) -> Any:
        if self.location_key == "address":
            return symbol.address
        return (int(symbol.type), symbol.address, str(symbol.namespace), symbol.raw_name)

    def add_external_location(self, source_symbol: Symbol, library: Optional[ExternalLibrary],
                              target_symbol: Optional[str], target_address: Optional[int],
                              auto: bool = False) -> ExternalLocation:
        if not isinstance(source_symbol, Symbol):
            raise TypeError("source_symbol must be a Symbol")
        if target_symbol is None and target_address is None:
            raise ValueError("External locations must have a target address and/or symbol")
        location = ExternalLocation(source_symbol, library, target_symbol, target_address)
        self._external_locations[self._location_key(source_symbol)] = location
        self.mutations.append(("add_external_location", source_symbol.address))
        return location

    def remove_external_location(self, source_symbol: Symbol) -> None:
        self._external_locations.pop(self._location_key(source_symbol), None)
        self.mutations.append(("remove_external_location", source_symbol.address))

    def get_external_location(self, source_symbol: Symbol) -> Optional[ExternalLocation]:
        return self._external_locations.get(self._location_key(source_symbol))

    def get_external_locations(self) -> List[ExternalLocation]:
        return list(self._external_locations.values())

    # -- undo
    def _snapshot(self) -> Tuple[Any, ...]:
        return (dict(self._user_symbols), dict(self._comments), dict(self._data_vars), copy.deepcopy(self._metadata),
                {a: list(t) for a, t in self._tags.items()}, dict(self._external_locations))

    def _restore(self, snapshot: Tuple[Any, ...]) -> None:
        (self._user_symbols, self._comments, self._data_vars, self._metadata, self._tags,
         self._external_locations) = snapshot

    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        snapshot = self._snapshot()
        self.open_undo = "transaction"
        try:
            yield
        except BaseException:
            self._restore(snapshot)
            self.reverted_groups += 1
            raise
        else:
            self.undo_groups += 1
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        return self.open_undo

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self.reverted_groups += 1
        self.open_undo = None

    # -- type libraries
    def add_type_library(self, lib: TypeLibrary) -> None:
        if lib not in self.type_libraries:
            self.type_libraries.append(lib)

    def get_type_library(self, name: str) -> Optional[TypeLibrary]:
        return next((lib for lib in self.type_libraries if lib.name == name), None)

    def import_library_object(self, name: str, lib: Optional[TypeLibrary] = None) -> Optional[Type]:
        libraries = [lib] if lib is not None else self.type_libraries
        for library in libraries:
            found = library.get_named_object(QualifiedName(name))
            if found is not None:
                return found
        return None

    def record_imported_object_library(self, lib: TypeLibrary, name: str, addr: int, platform: Any = None) -> None:
        if not isinstance(lib, TypeLibrary):
            raise TypeError("lib must be a TypeLibrary")
        self.imported_objects[addr] = (lib, str(name))

    def lookup_imported_object_library(self, addr: int, platform: Any = None) -> Optional[Tuple[TypeLibrary, str]]:
        return self.imported_objects.get(addr)

    # -- analysis and reports
    def update_analysis(self) -> None:
        self.analysis_updates += 1

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


FakeBinaryView = BinaryView
