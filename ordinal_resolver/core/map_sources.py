"""Read any supported ordinal-map source file into a :class:`~ordinal_resolver.core.ordinal_map.MapDocument`.

Supported sources, recognised by content first and by extension second:

* map documents (``.json``, ``.json.gz``) -- see :mod:`ordinal_resolver.core.ordinal_map`;
* COFF import libraries (``.lib``) -- their import-by-ordinal objects;
* module-definition files (``.def``) -- their ``@ordinal`` exports.
"""

from __future__ import annotations

import os
from typing import Union

from .errors import ParseError
from .import_lib import def_table, is_import_library, tables_from_import_library
from .ordinal_map import MAX_FILE_BYTES, MapDocument, decode_document, read_limited

__all__ = ["MAX_LIBRARY_BYTES", "SOURCE_SUFFIXES", "is_map_source_name", "load_map_source", "source_kind"]

#: Map-source file names (compared case-insensitively).
SOURCE_SUFFIXES = (".json", ".json.gz", ".lib", ".def")
#: Largest import library read (umbrella libraries of the Windows SDK reach a few tens of MiB).
MAX_LIBRARY_BYTES = 256 * 1024 * 1024


def is_map_source_name(name: str) -> bool:
    return name.lower().endswith(SOURCE_SUFFIXES)


def source_kind(path: Union[str, "os.PathLike[str]"]) -> str:
    """"import library", "module-definition file" or "map" (by extension)."""
    name = os.fspath(path).lower()
    if name.endswith(".lib"):
        return "import library"
    if name.endswith(".def"):
        return "module-definition file"
    return "map"


def load_map_source(path: Union[str, "os.PathLike[str]"]) -> MapDocument:
    """The ordinal tables of a map, import library or module-definition file.

    Raises ParseError for malformed or unsupported content and OSError when
    the file cannot be read.
    """
    name = os.path.basename(os.fspath(path))
    limit = MAX_LIBRARY_BYTES if name.lower().endswith(".lib") else MAX_FILE_BYTES
    data = read_limited(path, limit)
    if is_import_library(data):
        tables = tables_from_import_library(data, f"import library {name}")
        return MapDocument.create(tables, f"import-by-ordinal entries of {name}")
    if data[:2] == b"MZ":
        raise ParseError("this is a PE image, not a map: add its directory to 'DLL search paths' or use "
                         "'Resolve Ordinal Imports Using DLL...'")
    if name.lower().endswith(".def"):
        stem = name[: -len(".def")]
        return MapDocument.create([def_table(data, stem, f"module-definition file {name}")],
                                  f"@ordinal exports of {name}")
    if len(data) > MAX_FILE_BYTES:
        raise ParseError(f"{name} is larger than {MAX_FILE_BYTES} bytes")
    return decode_document(data)
