"""Static rules for the shipped package: pure core, relative imports, no dangerous calls."""

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "ordinal_resolver"
CORE = sorted((PACKAGE / "core").glob("*.py"))
ALL = sorted(PACKAGE.rglob("*.py")) + [ROOT / "__init__.py"]
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
NETWORK = {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "telnetlib", "xmlrpc", "asyncio", "requests"}


def _imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


def test_core_is_standard_library_only():
    assert CORE
    for path in CORE:
        for _node, module, level in _imports(path):
            if level:
                continue  # relative import inside the package
            top = module.partition(".")[0]
            assert top != "binaryninja", f"{path.name} imports binaryninja"
            if STDLIB:
                assert top in STDLIB, f"{path.name} imports non-stdlib module {module}"


def test_package_imports_itself_only_relatively():
    for path in ALL:
        for _node, module, level in _imports(path):
            if level == 0:
                assert module.partition(".")[0] != "ordinal_resolver", f"{path} uses an absolute self-import"


def test_only_the_adapter_and_plugin_import_binaryninja():
    importers = {path.name for path in ALL for _n, module, level in _imports(path)
                 if level == 0 and module.partition(".")[0] == "binaryninja"}
    assert importers == {"bn_adapter.py", "plugin.py"}


@pytest.mark.parametrize("path", ALL, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dangerous_calls_or_network(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "compile", "__import__"}, f"{path}: {node.func.id}()"
    for _node, module, level in _imports(path):
        if level == 0:
            top = module.partition(".")[0]
            assert top not in NETWORK | {"subprocess", "pickle", "marshal", "shelve", "ctypes"}, f"{path}: {module}"


@pytest.mark.parametrize("path", ALL, ids=lambda p: str(p.relative_to(ROOT)))
def test_python_3_10_compatible(path):
    source = path.read_text(encoding="utf-8")
    # The 3.10 grammar: no PEP 695 "type" statements or generic syntax, no except* groups.
    tree = ast.parse(source, filename=str(path), feature_version=(3, 10))
    for node in ast.walk(tree):
        assert type(node).__name__ not in {"TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple", "TryStar"}, path
    for _node, module, level in _imports(path):
        assert level or module.partition(".")[0] != "tomllib", f"{path}: tomllib is 3.11+"
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            names = {alias.name for alias in node.names}
            assert not names & {"Self", "override", "TypeAliasType"}, f"{path}: {names}"
    if path.name != "__init__.py":
        assert "from __future__ import annotations" in source, f"{path} lacks postponed annotations"
