"""Fake ``binaryninja.demangle``: the legacy ``demangle_ms`` contract only.

The real function returns ``(Type, [name components])`` on success and
``(None, mangled_name)`` on failure.  This fake understands the simple
``?name@scope@@...`` shape and anything registered in ``DEMANGLED``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from . import Type

DEMANGLED: Dict[str, Tuple[Optional[Type], List[str]]] = {}


def _simple(name: str) -> Optional[List[str]]:
    if not name.startswith("?") or name.startswith("??"):
        return None
    head, separator, _rest = name[1:].partition("@@")
    if not separator or not head:
        return None
    parts = head.split("@")
    if not all(parts):
        return None
    return list(reversed(parts[1:])) + [parts[0]]


def demangle_ms(archOrPlatform: Any, mangled_name: str,
                options: Any = False) -> Tuple[Optional[Type], Union[str, List[str]]]:
    if archOrPlatform is None:
        raise TypeError("demangle_ms needs an Architecture or Platform")
    if not isinstance(mangled_name, str):
        raise TypeError("mangled_name must be a str")
    if mangled_name in DEMANGLED:
        return DEMANGLED[mangled_name]
    parts = _simple(mangled_name)
    if parts is None:
        return None, mangled_name
    return Type("void __thiscall(void)", "()"), parts
