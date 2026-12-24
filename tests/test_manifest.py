"""plugin.json and the repository files must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) for v in manifest["installinstructions"].values())
    assert manifest["installinstructions"] == {
        platform: "Install via the Extension Manager (Plugins > Manage Extensions)."
        for platform in ("Darwin", "Linux", "Windows")}
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601


def test_long_description_tells_where_things_are(manifest):
    # 100+ characters of Markdown: the Extension Manager shows it instead of the README (whose relative links,
    # such as [LICENSE](LICENSE), would not resolve there).
    text = manifest["longdescription"]
    assert 100 <= len(text) < 4000 and text == text.strip()
    assert "## Features" in text and "## Usage" in text and text.index("## Features") < text.index("## Usage")
    assert "Plugins > Ordinal Resolver" in text and "Settings > Ordinal Resolver" in text
    from ordinal_resolver.plugin import _COMMANDS, MENU

    assert MENU == "Ordinal Resolver"
    for title, _description, _action, _valid in _COMMANDS:
        assert title in text, title
    assert "No ordinal maps are bundled" in text and "*Extra ordinal maps*" in text
    assert "](" not in text and "LICENSE" not in text
    assert manifest["author"] == "Kazuma Matsumoto"


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Ordinal Resolver" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    description = manifest["description"]
    assert description == "Resolve PE ordinal imports to names and types"
    assert 0 < len(description) <= 50 and "\n" not in description


def test_version(manifest):
    assert manifest["version"] == "1.0.6" and VERSION_RE.match(manifest["version"])
    from ordinal_resolver import __version__

    assert __version__ == manifest["version"]
    assert f'version = "{manifest["version"]}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_license(manifest):
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_repository_files():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject


def _toml_table(text, name):
    """The ``key = value`` lines of one ``[name]`` table (enough for this pyproject; tomllib is 3.11+)."""
    lines = text.split("\n")
    start = lines.index(f"[{name}]") + 1
    body = []
    for line in lines[start:]:
        if line.startswith("["):
            break
        if line.strip():
            body.append(line.strip())
    return body


def test_pyproject_header_and_core_coverage_gate():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert text.split("\n")[0] == "# Ordinal Resolver is a Binary Ninja plugin, not an installable Python distribution."
    assert _toml_table(text, "tool.pytest.ini_options") == ['testpaths = ["tests"]',
                                                            'addopts = "--import-mode=importlib -q"']
    assert _toml_table(text, "tool.coverage.run") == ['source = ["ordinal_resolver"]', "branch = true"]
    report = _toml_table(text, "tool.coverage.report")
    assert 'include = ["ordinal_resolver/core/*"]' in report and "fail_under = 90" in report
    assert "show_missing = true" in report
    from ordinal_resolver import __version__

    assert f'version = "{__version__}"' in _toml_table(text, "project")


def test_ci_runs_the_full_matrix_with_the_coverage_gate():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # scarce macOS runners get CANCELLED when many releases run at once
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


def test_entry_point_shape():
    source = (ROOT / "__init__.py").read_text(encoding="utf-8")
    assert "from .ordinal_resolver.plugin import register as _r" in source and "_r()" in source
    assert "except ImportError" in source
