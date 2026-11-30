"""Recognise symbol names that still carry an unresolved import ordinal.

Accepted spellings (``<n>`` is decimal):

========================  ====================================================
``Ordinal_<module>_<n>``  Binary Ninja's PE loader (``"Ordinal_" + dll name
                          without extension + "_" + entry``); the dll name keeps
                          its case and may contain underscores, so the ordinal
                          is the number after the *last* underscore.
``Ordinal_<n>``           Module-less form (e.g. Ghidra); the module comes from
                          ``default_module``.
``#<n>``                  Bare ordinal; module from ``default_module``.
``<module>.#<n>``         Forwarder syntax, also ``<module>#<n>`` and
                          ``<module>!#<n>`` / ``<module>!Ordinal_<n>``.
========================  ====================================================

Any of these may carry an import decoration prefix (``__imp_``, ``__imp__``,
``_imp_``, ``_imp__``, ``j_``), which is reported back so a rename can keep it.

Binary Ninja formats the number as ``(int)entry`` after clearing only the top
bit of the thunk, so malformed thunks can produce values above 0xFFFF or even
negative ones; the loader imports ``entry & 0xFFFF``, and so does this parser
(``OrdinalSymbol.masked`` tells when that happened).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple

from .names import normalize_module_name

__all__ = [
    "MAX_SYMBOL_INPUT",
    "OrdinalSymbol",
    "format_ordinal_symbol",
    "parse_ordinal_symbol",
    "parse_ordinal_symbol_ex",
]

#: Longer names are never ordinal placeholders and are rejected without running a regex.
MAX_SYMBOL_INPUT = 1024

_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_", "j_")
_DIGITS = "[0-9]"
_BINJA = re.compile(rf"Ordinal_(?P<module>.+)_(?P<num>-?{_DIGITS}{{1,10}})", re.ASCII)
_PLAIN = re.compile(rf"(?:[Oo]rdinal_|#)(?P<num>{_DIGITS}{{1,5}})", re.ASCII)
_MODULE_HASH = re.compile(rf"(?P<module>[^#!]+?)(?:[.!])?#(?P<num>{_DIGITS}{{1,5}})", re.ASCII)
_MODULE_BANG = re.compile(rf"(?P<module>[^#!]+)!Ordinal_(?P<num>{_DIGITS}{{1,5}})", re.ASCII)
_INT32_MIN, _INT32_MAX = -(1 << 31), (1 << 31) - 1


@dataclass(frozen=True)
class OrdinalSymbol:
    module: str  #: normalised module, "" when neither the name nor the default supplies one
    ordinal: int  #: effective 16-bit ordinal
    prefix: str = ""  #: import decoration in front of the placeholder
    style: str = ""  #: "binja", "plain", "module-hash" or "module-bang"
    raw_value: int = 0  #: the number as written
    module_from_name: bool = False  #: True when the module came from the name itself

    @property
    def masked(self) -> bool:
        return self.raw_value != self.ordinal


def _split_prefix(name: str) -> Tuple[str, str]:
    for prefix in _PREFIXES:
        if name.startswith(prefix) and len(name) > len(prefix):
            return prefix, name[len(prefix):]
    return "", name


def parse_ordinal_symbol_ex(name: object, default_module: object = "") -> Optional[OrdinalSymbol]:
    """Full parse result for ``name``, or None when it is not an ordinal placeholder."""
    if not isinstance(name, str) or not name or len(name) > MAX_SYMBOL_INPUT or not name.isprintable():
        return None
    fallback = normalize_module_name(default_module)
    prefix, body = _split_prefix(name)

    match = _PLAIN.fullmatch(body)
    if match:
        value = int(match.group("num"))
        if value > 0xFFFF:
            return None
        return OrdinalSymbol(fallback, value, prefix, "plain", value, False)

    match = _BINJA.fullmatch(body)
    if match:
        module = normalize_module_name(match.group("module"))
        value = int(match.group("num"))
        if not module or not _INT32_MIN <= value <= _INT32_MAX:
            return None
        return OrdinalSymbol(module, value & 0xFFFF, prefix, "binja", value, True)

    for style, pattern in (("module-bang", _MODULE_BANG), ("module-hash", _MODULE_HASH)):
        match = pattern.fullmatch(body)
        if match:
            module = normalize_module_name(match.group("module"))
            value = int(match.group("num"))
            if not module or value > 0xFFFF:
                return None
            return OrdinalSymbol(module, value, prefix, style, value, True)
    return None


def parse_ordinal_symbol(name: object, default_module: object = "") -> Optional[Tuple[str, int]]:
    """``(module, ordinal)`` for an ordinal placeholder name, else None.

    >>> parse_ordinal_symbol("Ordinal_WS2_32_23")
    ('ws2_32', 23)
    >>> parse_ordinal_symbol("#23", "WS2_32.dll")
    ('ws2_32', 23)

    The module is ``""`` when neither the name nor ``default_module`` names one.
    """
    parsed = parse_ordinal_symbol_ex(name, default_module)
    return None if parsed is None else (parsed.module, parsed.ordinal)


def format_ordinal_symbol(import_name: str, ordinal: int) -> str:
    """The placeholder Binary Ninja's PE loader gives an unresolved import.

    ``import_name`` is the DLL name as written in the import directory
    (``"WS2_32.dll"``); like the loader, everything from its last dot on is
    dropped and the case is kept: ``Ordinal_WS2_32_23``.
    """
    if not isinstance(ordinal, int) or isinstance(ordinal, bool) or not 0 <= ordinal <= 0xFFFF:
        raise ValueError(f"ordinal must be 0..65535, not {ordinal!r}")
    if not isinstance(import_name, str):
        raise ValueError(f"invalid module name {import_name!r}")
    stem = import_name.rsplit(".", 1)[0] if "." in import_name else import_name
    if not stem or not stem.isprintable() or not normalize_module_name(stem):
        raise ValueError(f"invalid module name {import_name!r}")
    return f"Ordinal_{stem}_{ordinal}"
