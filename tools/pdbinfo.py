"""Developer-side readers used by gen_bundled_maps.py.

The CodeView, MSF/PDB and import-library readers live in the plugin's core
package (``ordinal_resolver.core.pdb`` and ``ordinal_resolver.core.import_lib``),
because the plugin uses them at run time too; they are re-exported here.  Only
the version-resource reader is generator-specific.

All reads go through the core ByteReader, so malformed input raises ParseError.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ordinal_resolver.core.byte_reader import ByteReader  # noqa: E402
from ordinal_resolver.core.import_lib import (  # noqa: E402,F401
    ShortImport,
    iter_import_library,
    ordinal_imports,
    undecorate_c_name,
)
from ordinal_resolver.core.pdb import (  # noqa: E402,F401
    MSF7_MAGIC,
    S_PUB32,
    CodeView,
    Msf,
    PdbInfo,
    PublicSymbol,
    group_publics,
    read_codeview,
    read_pdb,
    read_pdb_publics,
)
from ordinal_resolver.core.pe_exports import _AddressSpace, parse_pe_headers  # noqa: E402

__all__ = [
    "CodeView", "MSF7_MAGIC", "Msf", "PdbInfo", "PublicSymbol", "S_PUB32", "ShortImport", "group_publics",
    "iter_import_library", "ordinal_imports", "read_codeview", "read_file_version", "read_pdb", "read_pdb_publics",
    "undecorate_c_name",
]

MAX_RESOURCE_ENTRIES = 256


def read_file_version(data: bytes) -> Optional[str]:
    """FileVersion from VS_FIXEDFILEINFO of the first RT_VERSION resource."""
    reader = ByteReader(data)
    headers = parse_pe_headers(reader)
    if len(headers.data_directories) <= 2 or not headers.data_directories[2][0]:
        return None
    base = headers.data_directories[2][0]
    space = _AddressSpace(reader, headers, "file")

    def entries(directory_rva: int) -> List[Tuple[int, int]]:
        head = space.read(directory_rva, 16, "resource directory")
        named, ids = struct.unpack_from("<HH", head, 12)
        count = min(named + ids, MAX_RESOURCE_ENTRIES)
        raw = space.read(directory_rva + 16, 8 * count, "resource entries")
        return [struct.unpack_from("<II", raw, 8 * i) for i in range(count)]

    for ident, target in entries(base):
        if ident != 16 or not target & 0x80000000:
            continue
        for _name, lang_dir in entries(base + (target & 0x7FFFFFFF)):
            if not lang_dir & 0x80000000:
                continue
            for _lang, leaf in entries(base + (lang_dir & 0x7FFFFFFF)):
                if leaf & 0x80000000:
                    continue
                data_rva, data_size = struct.unpack("<II", space.read(base + leaf, 8, "resource data entry"))
                blob = space.read(data_rva, data_size, "version resource")
                pos = blob.find(struct.pack("<I", 0xFEEF04BD))
                if pos < 0 or pos + 16 > len(blob):
                    return None
                ms, ls = struct.unpack_from("<II", blob, pos + 8)
                return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    return None
