"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

from fake_views import IAT, make_view
from sample_maps import path as sample_map

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = [
    "Ordinal Resolver\\Resolve Ordinal Imports",
    "Ordinal Resolver\\Resolve Ordinal Imports Using DLL...",
    "Ordinal Resolver\\Preview Ordinal Imports",
    "Ordinal Resolver\\Revert Resolved Names",
    "Ordinal Resolver\\Export Ordinal Map From DLL or Import Library...",
]


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    assert [c["name"] for c in bn.PluginCommand.registered] == EXPECTED_COMMANDS
    assert all(c["kind"] == "view" for c in bn.PluginCommand.registered)
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.ordinal_resolver.plugin"]
    assert sys.modules[f"{name}.ordinal_resolver.bn_adapter"] is plugin.adapter
    assert f"{name}.ordinal_resolver.core.planner" in sys.modules  # relative imports resolved inside the package
    assert bn.Settings().contains("ordinal_resolver.mapPaths")
    assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1  # automatic resolving (off by default)


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.ordinal_resolver.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_two_installations_do_not_share_state(unload):
    first, second = load_entry_point(), load_entry_point()
    unload.extend([first, second])
    assert sys.modules[f"{first}.ordinal_resolver.plugin"] is not sys.modules[f"{second}.ordinal_resolver.plugin"]
    assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.ordinal_resolver.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.ordinal_resolver.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # A tool importing the repository's __init__.py as a top-level module has no parent package,
    # so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    bn.Settings().set_string_list("ordinal_resolver.mapPaths", [sample_map()])  # no maps are bundled
    bv = make_view()
    resolve = commands["Ordinal Resolver\\Resolve Ordinal Imports"]
    assert resolve["is_valid"](bv) is True and resolve["is_valid"](None) is False
    task = resolve["action"](bv)
    assert task.outcome.applied.renamed == 6 and bv.get_symbol_at(IAT).raw_name == "socket"
    revert = commands["Ordinal Resolver\\Revert Resolved Names"]
    assert revert["action"](bv).result.restored == 6 and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"
