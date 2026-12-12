"""Normalisation and validation helpers shared by the core modules."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

__all__ = [
    "ARCH_KEYS",
    "MAX_MODULE_LENGTH",
    "MAX_SYMBOL_NAME_LENGTH",
    "PE_EXTENSIONS",
    "is_valid_symbol_name",
    "loader_raw_name",
    "normalize_arch",
    "normalize_module_name",
]

#: Longest module name accepted anywhere (Windows path components stop at 255).
MAX_MODULE_LENGTH = 255
#: Longest symbol name accepted anywhere (MSVC decorated names stop at 4096).
MAX_SYMBOL_NAME_LENGTH = 4096

#: Architecture keys used by ordinal tables; "any" applies to every architecture.
ARCH_KEYS = ("any", "x86", "x64", "arm64", "arm")

# Extensions the Windows loader resolves imports against.  Only these are
# stripped, so "api-ms-win-core-synch-l1-2-0" or "Contoso.Widgets" keep their dots.
PE_EXTENSIONS = (".dll", ".ocx", ".drv", ".sys", ".exe", ".cpl", ".efi", ".scr", ".ax", ".acm", ".tsp")
_PE_EXTENSIONS = PE_EXTENSIONS

_ARCH_ALIASES = MappingProxyType({
    "any": "any",
    "x86": "x86",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "ia32": "x86",
    "x86_32": "x86",
    "win32": "x86",
    "x64": "x64",
    "x86_64": "x64",
    "x86-64": "x64",
    "amd64": "x64",
    "win64": "x64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "arm64ec": "arm64",
    "arm": "arm",
    "armv7": "arm",
    "armnt": "arm",
    "thumb": "arm",
    "thumb2": "arm",
})


def normalize_module_name(name: Any) -> str:
    """Canonical module key: base name, lower case, without a PE extension.

    ``"C:\\Windows\\System32\\WS2_32.DLL"`` -> ``"ws2_32"``.  Anything that is not
    a string, or is too long, normalises to ``""`` (unknown module).
    """
    if not isinstance(name, str):
        return ""
    text = name.strip().replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    text = text.rstrip(". ")
    for extension in _PE_EXTENSIONS:
        if text.endswith(extension) and len(text) > len(extension):
            text = text[: -len(extension)]
            break
    if len(text) > MAX_MODULE_LENGTH or not text.isprintable():
        return ""
    return text


def normalize_arch(name: Any) -> str:
    """Map an architecture spelling (Binary Ninja, PE, common aliases) to an ``ARCH_KEYS`` entry, or ""."""
    if not isinstance(name, str):
        return ""
    key = name.strip().lower()
    if key.startswith("windows-"):
        key = key[len("windows-"):]
    return _ARCH_ALIASES.get(key, "")


def is_valid_symbol_name(name: Any) -> bool:
    """True for a non-empty, printable string no longer than ``MAX_SYMBOL_NAME_LENGTH``."""
    return isinstance(name, str) and 0 < len(name) <= MAX_SYMBOL_NAME_LENGTH and name.isprintable()


def loader_raw_name(name: str) -> str:
    """The raw symbol name Binary Ninja's PE loader would give an import called ``name``.

    The loader prefixes ``_`` when a name does not start with an ASCII letter,
    ``_``, ``?``, ``$`` or ``@``; applying the same rule keeps renamed imports
    indistinguishable from ones the loader named itself.
    """
    if name and not ("A" <= name[0] <= "Z" or "a" <= name[0] <= "z" or name[0] in "_?$@"):
        return "_" + name
    return name
