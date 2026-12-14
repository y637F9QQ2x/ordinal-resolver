"""The fake API must keep the real API's signatures and enum values for everything the plugin uses.

The real Python sources are read as text (never imported), from ``BN_PYTHON_API``
or the default install locations; without them these checks are skipped.
"""

import ast
import enum
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest
from binaryninja import demangle as fake_demangle


def _real_api_dir():
    candidates = []
    if os.environ.get("BN_PYTHON_API"):
        candidates.append(Path(os.environ["BN_PYTHON_API"]))
    for variable, parts in (("LOCALAPPDATA", ("Programs", "Vector35", "BinaryNinja")),
                            ("ProgramFiles", ("Vector35", "BinaryNinja"))):
        if os.environ.get(variable):
            candidates.append(Path(os.environ[variable]).joinpath(*parts, "python", "binaryninja"))
    candidates += [Path("/Applications/Binary Ninja.app/Contents/Resources/python/binaryninja"),
                   Path.home() / "binaryninja" / "python" / "binaryninja"]
    return next((c for c in candidates if (c / "binaryview.py").is_file()), None)


REAL = _real_api_dir()
pytestmark = pytest.mark.skipif(REAL is None, reason="Binary Ninja Python API sources not found (set BN_PYTHON_API)")

SIGNATURES = [
    ("binaryview.py", "BinaryView", "get_symbols_of_type", fake.BinaryView.get_symbols_of_type),
    ("binaryview.py", "BinaryView", "get_symbol_at", fake.BinaryView.get_symbol_at),
    ("binaryview.py", "BinaryView", "get_symbols", fake.BinaryView.get_symbols),
    ("binaryview.py", "BinaryView", "define_user_symbol", fake.BinaryView.define_user_symbol),
    ("binaryview.py", "BinaryView", "undefine_user_symbol", fake.BinaryView.undefine_user_symbol),
    ("binaryview.py", "BinaryView", "define_auto_symbol", fake.BinaryView.define_auto_symbol),
    ("binaryview.py", "BinaryView", "query_metadata", fake.BinaryView.query_metadata),
    ("binaryview.py", "BinaryView", "store_metadata", fake.BinaryView.store_metadata),
    ("binaryview.py", "BinaryView", "remove_metadata", fake.BinaryView.remove_metadata),
    ("binaryview.py", "BinaryView", "get_comment_at", fake.BinaryView.get_comment_at),
    ("binaryview.py", "BinaryView", "set_comment_at", fake.BinaryView.set_comment_at),
    ("binaryview.py", "BinaryView", "undoable_transaction", fake.BinaryView.undoable_transaction),
    ("binaryview.py", "BinaryView", "begin_undo_actions", fake.BinaryView.begin_undo_actions),
    ("binaryview.py", "BinaryView", "commit_undo_actions", fake.BinaryView.commit_undo_actions),
    ("binaryview.py", "BinaryView", "import_library_object", fake.BinaryView.import_library_object),
    ("binaryview.py", "BinaryView", "record_imported_object_library", fake.BinaryView.record_imported_object_library),
    ("binaryview.py", "BinaryView", "lookup_imported_object_library", fake.BinaryView.lookup_imported_object_library),
    ("binaryview.py", "BinaryView", "define_user_data_var", fake.BinaryView.define_user_data_var),
    ("binaryview.py", "BinaryView", "undefine_user_data_var", fake.BinaryView.undefine_user_data_var),
    ("binaryview.py", "BinaryView", "get_data_var_at", fake.BinaryView.get_data_var_at),
    ("binaryview.py", "BinaryView", "update_analysis", fake.BinaryView.update_analysis),
    ("binaryview.py", "BinaryView", "show_markdown_report", fake.BinaryView.show_markdown_report),
    ("binaryview.py", "BinaryView", "internal_namespace", fake.BinaryView.internal_namespace),
    ("binaryview.py", "BinaryView", "external_namespace", fake.BinaryView.external_namespace),
    ("binaryview.py", "BinaryView", "read", fake.BinaryView.read),
    ("binaryview.py", "BinaryView", "range_contains_relocation", fake.BinaryView.range_contains_relocation),
    ("binaryview.py", "BinaryView", "write", fake.BinaryView.write),
    ("binaryview.py", "BinaryView", "define_data_var", fake.BinaryView.define_data_var),
    ("binaryview.py", "BinaryView", "parse_type_string", fake.BinaryView.parse_type_string),
    ("binaryview.py", "BinaryView", "add_type_library", fake.BinaryView.add_type_library),
    ("binaryview.py", "BinaryView", "create_tag_type", fake.BinaryView.create_tag_type),
    ("binaryview.py", "BinaryView", "get_tag_type", fake.BinaryView.get_tag_type),
    ("binaryview.py", "BinaryView", "add_tag", fake.BinaryView.add_tag),
    ("binaryview.py", "BinaryView", "get_tags_at", fake.BinaryView.get_tags_at),
    ("binaryview.py", "BinaryView", "remove_user_data_tags_of_type", fake.BinaryView.remove_user_data_tags_of_type),
    ("binaryview.py", "BinaryView", "add_external_library", fake.BinaryView.add_external_library),
    ("binaryview.py", "BinaryView", "get_external_library", fake.BinaryView.get_external_library),
    ("binaryview.py", "BinaryView", "get_external_libraries", fake.BinaryView.get_external_libraries),
    ("binaryview.py", "BinaryView", "add_external_location", fake.BinaryView.add_external_location),
    ("binaryview.py", "BinaryView", "remove_external_location", fake.BinaryView.remove_external_location),
    ("binaryview.py", "BinaryView", "get_external_location", fake.BinaryView.get_external_location),
    ("binaryview.py", "BinaryView", "get_external_locations", fake.BinaryView.get_external_locations),
    ("binaryview.py", "BinaryViewType", "add_binaryview_initial_analysis_completion_event",
     fake.BinaryViewType.add_binaryview_initial_analysis_completion_event),
    ("platform.py", "Platform", "get_type_libraries_by_name", fake.Platform.get_type_libraries_by_name),
    ("types.py", "Symbol", "__init__", fake.Symbol.__init__),
    ("types.py", "Type", "pointer", fake.Type.pointer),
    ("types.py", "QualifiedName", "__init__", fake.QualifiedName.__init__),
    ("plugin.py", "PluginCommand", "register", fake.PluginCommand.register),
    ("plugin.py", "PluginCommand", "register_for_address", fake.PluginCommand.register_for_address),
    ("plugin.py", "BackgroundTaskThread", "__init__", fake.BackgroundTaskThread.__init__),
    ("plugin.py", "BackgroundTask", "__init__", fake.BackgroundTask.__init__),
    ("settings.py", "Settings", "__init__", fake.Settings.__init__),
    ("settings.py", "Settings", "register_group", fake.Settings.register_group),
    ("settings.py", "Settings", "register_setting", fake.Settings.register_setting),
    ("settings.py", "Settings", "contains", fake.Settings.contains),
    ("settings.py", "Settings", "get_bool", fake.Settings.get_bool),
    ("settings.py", "Settings", "get_string_list", fake.Settings.get_string_list),
    ("settings.py", "Settings", "set_bool", fake.Settings.set_bool),
    ("settings.py", "Settings", "set_string_list", fake.Settings.set_string_list),
    ("interaction.py", None, "get_open_filename_input", fake.get_open_filename_input),
    ("interaction.py", None, "get_save_filename_input", fake.get_save_filename_input),
    ("interaction.py", None, "show_message_box", fake.show_message_box),
    ("interaction.py", None, "get_choice_input", fake.get_choice_input),
    ("settings.py", "Settings", "get_string", fake.Settings.get_string),
    ("interaction.py", None, "show_markdown_report", fake.show_markdown_report),
    ("log.py", None, "log_info", fake.log_info),
    ("log.py", None, "log_warn", fake.log_warn),
    ("log.py", None, "log_error", fake.log_error),
    ("log.py", None, "log_debug", fake.log_debug),
    ("demangle.py", None, "demangle_ms", fake_demangle.demangle_ms),
]

ENUMS = [fake.SymbolType, fake.SymbolBinding, fake.HighlightStandardColor, fake.MessageBoxButtonSet,
         fake.MessageBoxIcon, fake.MessageBoxButtonResult, fake.MetadataStoreFlag, fake.SettingsScope,
         fake.SegmentFlag, fake.SectionSemantics]


def _parse(file):
    return ast.parse((REAL / file).read_text(encoding="utf-8"), filename=file)


def _real_parameters(file, cls, name):
    scope = _parse(file).body
    if cls is not None:
        classes = [n for n in scope if isinstance(n, ast.ClassDef) and n.name == cls]
        assert classes, f"{cls} not found in {file}"
        scope = classes[0].body
    functions = [n for n in scope if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
    assert functions, f"{cls}.{name} not found in {file}"
    function = functions[0]
    args = function.args
    positional = [a.arg for a in args.posonlyargs + args.args]
    required = len(positional) - len(args.defaults)
    is_static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in function.decorator_list)
    if cls is not None and not is_static and positional:
        positional, required = positional[1:], required - 1
    names = positional + [a.arg for a in args.kwonlyargs]
    return names, required


def _fake_parameters(function):
    parameters = list(inspect.signature(function).parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    names = [p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    required = sum(1 for p in parameters if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY,
                                                                                 p.POSITIONAL_OR_KEYWORD))
    return names, required


@pytest.mark.parametrize("file,cls,name,function", SIGNATURES, ids=lambda v: v if isinstance(v, str) else "")
def test_signature_matches_the_real_api(file, cls, name, function):
    assert _fake_parameters(function) == _real_parameters(file, cls, name)


#: Properties (or plain attributes) the plugin reads, and the real class that must define them.
ATTRIBUTES = [
    ("binaryview.py", "CoreDataVariable", "auto_discovered", fake.DataVariable),
    ("binaryview.py", "CoreDataVariable", "type", fake.DataVariable),
    ("binaryview.py", "TagType", "name", fake.TagType),
    ("binaryview.py", "Tag", "type", fake.Tag),
    ("externallibrary.py", "ExternalLibrary", "name", fake.ExternalLibrary),
    ("externallibrary.py", "ExternalLibrary", "backing_file", fake.ExternalLibrary),
    ("externallibrary.py", "ExternalLocation", "source_symbol", fake.ExternalLocation),
    ("externallibrary.py", "ExternalLocation", "library", fake.ExternalLocation),
    ("externallibrary.py", "ExternalLocation", "target_symbol", fake.ExternalLocation),
    ("externallibrary.py", "ExternalLocation", "has_target_symbol", fake.ExternalLocation),
    ("externallibrary.py", "ExternalLocation", "target_address", fake.ExternalLocation),
    ("externallibrary.py", "ExternalLocation", "has_target_address", fake.ExternalLocation),
    ("project.py", "ProjectFile", "path_on_disk", fake.ProjectFile),
    ("project.py", "ProjectFile", "name", fake.ProjectFile),
    ("project.py", "Project", "files", fake.Project),
    ("filemetadata.py", "FileMetadata", "session_id", fake.FileMetadata),
    ("filemetadata.py", "FileMetadata", "original_filename", fake.FileMetadata),
    ("binaryview.py", "BinaryView", "project", fake.BinaryView),
    ("binaryview.py", "BinaryView", "type_libraries", fake.BinaryView),
    ("binaryview.py", "BinaryView", "parent_view", fake.BinaryView),
    ("binaryview.py", "BinaryView", "image_base", fake.BinaryView),
    ("binaryview.py", "BinaryView", "start", fake.BinaryView),
    ("binaryview.py", "BinaryView", "length", fake.BinaryView),
    ("binaryview.py", "BinaryView", "end", fake.BinaryView),
    ("binaryview.py", "Tag", "data", fake.Tag),
    ("types.py", "CoreSymbol", "auto", fake.Symbol),
]


@pytest.mark.parametrize("file,cls,name,fake_class", ATTRIBUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_attributes_exist_in_the_real_api(file, cls, name, fake_class):
    classes = [n for n in _parse(file).body if isinstance(n, ast.ClassDef) and n.name == cls]
    assert classes, f"{cls} not found in {file}"
    members = {n.name for n in classes[0].body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert name in members, f"the real {cls} has no {name}"
    probe = fake_class.__dict__.get(name)
    assert probe is not None or name in getattr(fake_class.__init__, "__code__").co_names, \
        f"the fake {fake_class.__name__} does not provide {name}"


#: Fake classes and the real classes they stand in for.
MIRRORED = [
    ("binaryview.py", "BinaryView", fake.BinaryView),
    ("binaryview.py", "BinaryViewType", fake.BinaryViewType),
    ("binaryview.py", "Segment", fake.Segment),
    ("binaryview.py", "Section", fake.Section),
    ("binaryview.py", "DataVariable", fake.DataVariable),
    ("binaryview.py", "Tag", fake.Tag),
    ("binaryview.py", "TagType", fake.TagType),
    ("types.py", "Symbol", fake.Symbol),
    ("types.py", "Type", fake.Type),
    ("types.py", "PointerType", fake.PointerType),
    ("types.py", "QualifiedName", fake.QualifiedName),
    ("types.py", "NameSpace", fake.NameSpace),
    ("externallibrary.py", "ExternalLibrary", fake.ExternalLibrary),
    ("externallibrary.py", "ExternalLocation", fake.ExternalLocation),
    ("project.py", "Project", fake.Project),
    ("project.py", "ProjectFile", fake.ProjectFile),
    ("filemetadata.py", "FileMetadata", fake.FileMetadata),
    ("platform.py", "Platform", fake.Platform),
    ("typelibrary.py", "TypeLibrary", fake.TypeLibrary),
    ("architecture.py", "Architecture", fake.Architecture),
    ("settings.py", "Settings", fake.Settings),
    ("plugin.py", "PluginCommand", fake.PluginCommand),
    ("plugin.py", "BackgroundTask", fake.BackgroundTask),
    ("plugin.py", "BackgroundTaskThread", fake.BackgroundTaskThread),
    ("function.py", "Function", fake.Function),
]


def _real_dunders(file, cls):
    """Dunder methods of ``cls`` and of its base classes defined in the same file."""
    classes = {n.name: n for n in _parse(file).body if isinstance(n, ast.ClassDef)}
    assert cls in classes, f"{cls} not found in {file}"
    found, pending, seen = set(), [cls], set()
    while pending:
        name = pending.pop()
        if name in seen or name not in classes:
            continue
        seen.add(name)
        node = classes[name]
        found |= {n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and n.name.startswith("__") and n.name.endswith("__")}
        pending += [base.id if isinstance(base, ast.Name) else getattr(base, "attr", "") for base in node.bases]
    return found


@pytest.mark.parametrize("file,cls,fake_class", MIRRORED, ids=lambda v: v if isinstance(v, str) else "")
def test_fakes_define_no_dunder_the_real_class_lacks(file, cls, fake_class):
    # A fake BinaryView.__len__ once hid that len() fails on a real view (the real class has only "length").
    own = {name for name, value in vars(fake_class).items()
           if name.startswith("__") and name.endswith("__") and inspect.isfunction(value)}
    extra = own - {"__init__", "__repr__"} - _real_dunders(file, cls)
    assert not extra, f"the fake {fake_class.__name__} defines {sorted(extra)}, which the real {cls} lacks"


def test_the_real_settings_schema_has_the_aliases_property():
    # The settings migration from "ordinalResolver.<name>" registers the old keys as "aliases" of the new ones.
    classes = [n for n in _parse("settings.py").body if isinstance(n, ast.ClassDef) and n.name == "Settings"]
    assert classes, "Settings not found in settings.py"
    doc = ast.get_docstring(classes[0]) or ""
    rows = [line.split() for line in doc.splitlines() if line.strip().startswith('"aliases"')]
    assert rows and rows[0][1:3] == ["array", ":"], rows
    assert "deprecated setting key" in doc


def test_the_fake_data_variable_has_no_auto_attribute():
    # The real DataVariable has only auto_discovered; code relying on "auto" would misjudge user types.
    assert not hasattr(fake.DataVariable(0, fake.Type("int"), True), "auto")


@pytest.mark.parametrize("fake_enum", ENUMS, ids=lambda e: e.__name__)
def test_enum_values_match_the_real_api(fake_enum):
    classes = [n for n in _parse("enums.py").body if isinstance(n, ast.ClassDef) and n.name == fake_enum.__name__]
    assert classes, fake_enum.__name__
    real = {}
    for statement in classes[0].body:
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Constant):
            real[statement.targets[0].id] = statement.value.value
    # __members__, not iteration: flag enums do not iterate over their zero-valued members.
    assert {name: member.value for name, member in fake_enum.__members__.items()} == real
    assert issubclass(fake_enum, enum.Enum)
