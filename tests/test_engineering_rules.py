"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "ordinal_resolver")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in ("__pycache__", ".pytest_cache"))
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
CORE_MODULES = ("byte_reader", "errors", "import_lib", "map_sources", "names", "ordinal_map", "pdb", "pe_exports",
                "pe_imports", "planner", "report", "results", "symbol_parser")
#: Core modules without a test module of their own: the exceptions, and the result records that the report
#: and adapter tests exercise.
UNTESTED_ALONE = ("errors", "results")


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def _readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def test_the_required_layout_exists():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {"__init__.py", "ordinal_resolver/__init__.py", "ordinal_resolver/bn_adapter.py",
            "ordinal_resolver/plugin.py", "ordinal_resolver/map_files.py",
            "ordinal_resolver/core/__init__.py"} | {f"ordinal_resolver/core/{m}.py" for m in CORE_MODULES} <= names
    tests = {_rel(path) for path in TEST_FILES}
    assert {"tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py", "tests/test_adapter.py",
            "tests/test_plugin.py", "tests/test_manifest.py", "tests/test_registration.py",
            "tests/test_core_fuzz.py", "tests/test_map_files.py"} <= tests
    for module in CORE_MODULES:
        if module not in UNTESTED_ALONE:
            assert f"tests/test_core_{module}.py" in tests, module


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            assert level == 1, f"{_rel(path)}: core modules import only their siblings"
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names or top == "__future__", f"{_rel(path)} imports {module}"


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "requests", "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
                "spawnvpe", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                "startfile", "fork", "forkpty", "remove", "unlink"}


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_network_or_file_removal(path):
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os":
                    assert func.attr not in DANGEROUS_OS, f"{_rel(path)}:{node.lineno} calls os.{func.attr}"
                if func.value.id == "importlib":
                    assert func.attr != "import_module", f"{_rel(path)}:{node.lineno}"


FILE_METHODS = {"write_text", "write_bytes", "read_text", "read_bytes", "mkdir", "iterdir", "scandir", "listdir",
                "rglob", "glob", "unlink", "rmdir", "touch"}
FILE_OS_CALLS = {"replace", "rename", "fdopen", "makedirs", "open", "walk", "stat"}
FILE_MODULES = {"tempfile", "shutil", "glob", "io"}


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in FILE_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in FILE_METHODS, f"{_rel(path)}:{node.lineno} uses {node.attr}"
            if isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr not in FILE_OS_CALLS, f"{_rel(path)}:{node.lineno} uses os.{node.attr}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{_rel(path)}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, f"{_rel(path)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} uses global state"
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            raise AssertionError(f"{_rel(path)} extends __all__ at run time")


def test_text_files_are_utf8_lf_without_bom():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or \
                    name in ("LICENSE", ".gitignore", ".gitattributes"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r" not in raw, f"{name} has CR line endings"
                raw.decode("utf-8")


_ASSISTANT = "cla" + "ude"
ATTRIBUTION_PHRASES = ("co-authored" + "-by", "generated with " + _ASSISTANT, "anthro" + "pic", _ASSISTANT + ".ai")
"""Spelled in pieces so that this file does not match itself."""


def test_no_ai_attribution_anywhere():
    paths = PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, name) for name in ("README.md", "plugin.json",
                                                                             "pyproject.toml")]
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            lowered = handle.read().lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{_rel(path)} mentions {phrase!r}"


def test_no_author_byline_in_the_readme():
    """The author's name belongs in LICENSE and plugin.json only; the README ends with the plain license line."""
    readme = _readme()
    assert "Matsumoto" not in readme
    assert not re.search(r"(?im)^\s*(author|created by|written by)\b|\bby Kazuma\b", readme)
    assert readme.endswith("\n## License\n\nMIT, see [LICENSE](LICENSE).\n")


def _section(text: str, heading: str) -> str:
    body = text.split(f"\n## {heading}\n", 1)[1]
    return body.split("\n## ", 1)[0]


def test_the_readme_credits_the_prior_art():
    readme = _readme()
    assert "## Prior art" in readme and "## Installation" in readme and "## Limitations" in readme
    prior_art = " ".join(_section(readme, "Prior art").split())
    for credit in ("github.com/erocarrera/pefile", "Ero Carrera", "ordlookup", "MIT license",
                   "github.com/NationalSecurityAgency/ghidra", "National Security Agency", "Apache License 2.0",
                   "CreateExportFileForDLL", "IDA Pro", "Hex-Rays", "IDS files", "Vector 35",
                   "github.com/microsoft/microsoft-pdb", "llvm.org/docs/PDB", "pe-format",
                   "module-definition-dot-def-files", "Dependency analyzer",
                   "github.com/shizmob/binja-depanalyzer", "Shiz", "codeberg.org/shiz/binja-depanalyzer",
                   "peutils", "github.com/404d/peutils", "404'd"):
        assert credit in prior_art, credit
    assert "No code from these projects is used; this implementation follows the public" in prior_art
    assert "not affiliated with or endorsed by" in prior_art and "With sincere thanks" in prior_art
    # Modest wording: no claim of being first, only, best, better or faster.
    assert not re.search(r"(?i)\b(the first|the only|best|better|faster|superior|unlike)\b", prior_art)
    assert not re.search(r"(?i)\b(first|only|best) (tool|plugin|extension|implementation)\b", readme)


def test_the_readme_says_that_no_ordinal_data_is_bundled():
    readme = _readme()
    assert "No ordinal maps are bundled" in _section(readme, "Limitations")
    assert "### Getting ordinal names" in readme and "PROVENANCE" not in readme
    flat = " ".join(readme.split())
    removed = "*Use bundled maps* (`ordinalResolver.useBundledMaps`) was removed together with the bundled maps"
    assert removed in flat
    flat = flat.replace(removed, "")
    assert "bundled maps" not in flat and "ships maps" not in flat


def test_the_readme_lists_every_command_and_setting():
    from ordinal_resolver import plugin

    readme = _readme()
    for title, _description, _action, _valid in plugin._COMMANDS:
        assert f"| {title} |" in readme, title
    settings = _section(readme, "Settings")
    for name, props in plugin.SETTINGS:
        assert f"| `ordinal_resolver.{name}` |" in settings, name
        assert props["title"] in settings, props["title"]
    assert "`ordinalResolver.<name>`" in settings and "alias" in settings


def test_no_bundled_data_tools_or_binaries_in_the_repository():
    """Nothing third-party ships: no data directory, no generator, and no binary or archive files at all."""
    assert not os.path.exists(os.path.join(PACKAGE, "core", "data"))
    assert not os.path.exists(os.path.join(PACKAGE, "data")) and not os.path.exists(os.path.join(ROOT, "tools"))
    assert not os.path.exists(os.path.join(ROOT, "tests", "data"))
    found = []
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in (".git", "__pycache__", ".pytest_cache")]
        found += [name for name in files if name.lower().endswith(
            (".gz", ".zip", ".lib", ".def", ".dll", ".exe", ".sys", ".pdb", ".ids", ".exports", ".bin"))]
    assert found == []


#: A drive-letter user or workspace folder, or a POSIX or tilde home directory.
_PERSONAL_PATH = re.compile(r"(?i)\b[a-z]:[\\/]+(users|tools)[\\/]|/home/[a-z]|/Users/[A-Za-z]|~[\\/]")


def test_no_personal_or_machine_paths_in_shipped_files():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in (".git", "__pycache__", ".pytest_cache")]
        for name in files:
            if not name.endswith((".py", ".md", ".json", ".toml", ".yml")) and name not in ("LICENSE", ".gitignore"):
                continue
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                match = _PERSONAL_PATH.search(handle.read())
            assert match is None, f"{_rel(os.path.join(directory, name))} contains {match.group(0)!r}"


def test_every_environment_variable_the_tests_read_is_documented():
    readme = _readme()
    development = readme[readme.index("## Development"):]
    development = development[:development.index("\n## ", 1)] if "\n## " in development[1:] else development
    pattern = re.compile(r"""os\.environ(?:\.get\(|\[)\s*["']([^"']+)["']""")
    read = set()
    for path in TEST_FILES:
        with open(path, encoding="utf-8") as handle:
            read |= set(pattern.findall(handle.read()))
    assert {"ORDINAL_RESOLVER_REAL_BINARIES", "ORDINAL_RESOLVER_SLOW", "BN_PYTHON_API"} <= read
    for variable in sorted(read):
        assert f"`{variable}" in development, variable


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))
