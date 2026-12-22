"""Ordinal-map files on disk: reading map sources and saving maps.

All file access of the plugin's map handling lives here; :mod:`ordinal_resolver.core`
only parses bytes.  Standard library only (no ``binaryninja``), so tests can
use it without Binary Ninja.  No ordinal maps are bundled with the plugin:
every map comes from a file the user configured or chose.
"""

from __future__ import annotations

import os
from typing import List, Optional, Union

from .core.errors import ParseError
from .core.map_sources import MAX_LIBRARY_BYTES, map_source_from_bytes
from .core.ordinal_map import MAX_FILE_BYTES, MapDocument, compress, decode_document, encode_document

__all__ = [
    "load_map_file",
    "load_map_source",
    "read_limited",
    "save_map_file",
]

PathLike = Union[str, "os.PathLike[str]"]


def read_limited(path: PathLike, limit: int = MAX_FILE_BYTES) -> bytes:
    """Read at most ``limit`` bytes of a file; ParseError when it is larger.  OSError propagates.

    A file whose size already exceeds ``limit`` is rejected before anything is
    read; the bounded read still catches one that grows in the meantime.
    """
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > limit:
            raise ParseError(f"{os.fspath(path)} is larger than {limit} bytes")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ParseError(f"{os.fspath(path)} is larger than {limit} bytes")
    return data


def load_map_file(path: PathLike) -> MapDocument:
    return decode_document(read_limited(path, MAX_FILE_BYTES))


def load_map_source(path: PathLike, warnings: Optional[List[str]] = None) -> MapDocument:
    """The ordinal tables of a map, import library or module-definition file.

    Raises ParseError for malformed or unsupported content and OSError when
    the file cannot be read.  ``warnings``: see
    :func:`~ordinal_resolver.core.map_sources.map_source_from_bytes`.
    """
    name = os.path.basename(os.fspath(path))
    limit = MAX_LIBRARY_BYTES if name.lower().endswith(".lib") else MAX_FILE_BYTES
    return map_source_from_bytes(name, read_limited(path, limit), warnings)


def save_map_file(path: PathLike, document: MapDocument, *, compressed: Optional[bool] = None) -> int:
    """Write ``document`` to ``path``; gzip when ``compressed`` (default: the path ends in ``.gz``).

    The file is written in place (the save dialog has already confirmed
    replacing it), so no temporary file is created and nothing is ever
    deleted.  A write that fails part-way leaves a truncated file, which
    :func:`load_map_file` rejects with ParseError, never a map that reads as
    valid.
    """
    target = os.fspath(path)
    if compressed is None:
        compressed = target.lower().endswith(".gz")
    blob = encode_document(document)
    if compressed:
        blob = compress(blob)
    with open(target, "wb") as out:
        out.write(blob)
    return len(blob)
