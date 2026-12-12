"""A small synthetic ordinal map for the tests (test helper).

No ordinal maps ship with the plugin, so tests that need names for the
imports of ``fake_views.make_view`` configure this map, exactly as a user
configures *Extra ordinal maps*.  The map is written by the tests into a
temporary directory (``conftest.py``); no map data is committed.  Its few
entries are well-known API names typed in for the tests.
"""

import os

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable
from ordinal_resolver.map_files import save_map_file

MFC42_1575 = "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"
MFC140U_256_X86 = "??$CopyElements@VCOleVariant@@@@YGXPAVCOleVariant@@PBV0@H@Z"
MFC140U_256_X64 = "??$CopyElements@VCOleVariant@@@@YAXPEAVCOleVariant@@PEBV0@_J@Z"

DOCUMENT = MapDocument.create([
    MapTable.create("ws2_32", "any", {1: "accept", 3: "closesocket", 4: "connect", 9: "htons", 16: "recv",
                                      19: "send", 23: "socket", 111: "WSAGetLastError", 115: "WSAStartup",
                                      116: "WSACleanup"}),
    MapTable.create("oleaut32", "any", {2: "SysAllocString", 6: "SysFreeString", 9: "VariantClear"}),
    MapTable.create("mfc42", "x86", {1575: MFC42_1575}),
    MapTable.create("mfc140u", "x86", {256: MFC140U_256_X86}),
    MapTable.create("mfc140u", "x64", {256: MFC140U_256_X64}),
], "synthetic ordinal map for the tests")

_PATH = []


def write(directory) -> str:
    """Write the sample map into ``directory`` and remember it as the one :func:`path` returns."""
    target = os.path.join(os.fspath(directory), "sample-ordinals.json.gz")
    save_map_file(target, DOCUMENT)
    _PATH[:] = [target]
    return target


def path() -> str:
    """The sample map written for this test session."""
    assert _PATH, "conftest.py writes the sample map before the tests run"
    return _PATH[0]


def options(**kwargs) -> adapter.Options:
    """``adapter.Options(**kwargs)`` with the sample map after any ``map_paths`` given."""
    kwargs["map_paths"] = tuple(kwargs.get("map_paths", ())) + (path(),)
    return adapter.Options(**kwargs)
