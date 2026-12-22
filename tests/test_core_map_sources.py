"""Map documents, import libraries and .def files through one entry point (core.map_sources).

The core works on bytes; reading the files is tested in test_map_files.py.
"""

import pytest

from ordinal_resolver.core import map_sources
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.map_sources import is_map_source_name, map_source_from_bytes, source_kind
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable, compress, encode_document
from pdb_synth import archive, member, short_import
from pe_synth import build_pe, named


def test_map_documents():
    blob = encode_document(MapDocument.create([MapTable.create("ws2_32", "any", {23: "socket"})]))
    assert map_source_from_bytes("net.json", blob).tables[0].as_dict() == {23: "socket"}
    assert map_source_from_bytes("net.json.gz", compress(blob)).tables[0].as_dict() == {23: "socket"}


def test_import_libraries():
    data = archive(member(b"v/", short_import(0x8664, "VendorInit", "VENDOR.dll", 1, 0)))
    document = map_source_from_bytes("vendor.lib", data)
    assert [(t.module, t.arch, t.as_dict()) for t in document.tables] == [("vendor", "x64", {1: "VendorInit"})]
    assert "vendor.lib" in document.source and document.tables[0].source == "import library vendor.lib"


def test_import_library_skips_are_reported():
    data = archive(member(b"v/", short_import(0x8664, "VendorInit", "VENDOR.dll", 1, 0)),
                   member(b"v/", short_import(0xA641, "ec_only", "VENDOR.dll", 2, 0)),
                   member(b"o/", short_import(0x1234, "f", "ODD.dll", 3, 0)),
                   member(b"o/", short_import(0x1234, "g", "ODD.dll", 4, 0)))
    warnings = []
    document = map_source_from_bytes("vendor.lib", data, warnings)
    assert [t.module for t in document.tables] == ["vendor"]
    assert warnings == ["vendor.lib: 1 import-by-ordinal object(s) skipped (ARM64EC object)",
                        "vendor.lib: 2 import-by-ordinal object(s) skipped (unknown machine)"]
    clean = []
    map_source_from_bytes("vendor.lib", archive(member(b"v/", short_import(0x8664, "A", "V.dll", 1, 0))), clean)
    map_source_from_bytes("Widgets.def", b"EXPORTS\n WidgetCreate @1\n", clean)
    assert clean == []
    assert map_source_from_bytes("vendor.lib", data) == document  # the list is optional


def test_import_library_without_lib_extension_is_recognised_by_content():
    data = archive(member(b"v/", short_import(0x14C, "_VendorInit@0", "VENDOR.dll", 1, 0)))
    assert map_source_from_bytes("vendor.bin", data).tables[0].as_dict() == {1: "VendorInit"}
    assert map_source_from_bytes("vendor.bin", memoryview(data)).tables[0].as_dict() == {1: "VendorInit"}


def test_def_files():
    document = map_source_from_bytes("Widgets.def", b"EXPORTS\n WidgetCreate @1\n")
    assert [(t.module, t.arch, t.as_dict()) for t in document.tables] == [("widgets", "any", {1: "WidgetCreate"})]
    assert document.source == "@ordinal exports of Widgets.def"


def test_pe_images_get_a_helpful_error():
    with pytest.raises(ParseError, match="DLL search paths"):
        map_source_from_bytes("ws2_32.json", build_pe([named(1, "x")]).data)


def test_size_limit(monkeypatch):
    monkeypatch.setattr(map_sources, "MAX_FILE_BYTES", 10)
    with pytest.raises(ParseError, match="big.lib is larger than 10 bytes"):
        map_source_from_bytes("big.lib", b"x" * 20)  # not an archive after all: a map, and too large for one


def test_names_and_kinds():
    assert is_map_source_name("A.JSON.GZ") and is_map_source_name("x.lib") and is_map_source_name("y.DEF")
    assert not is_map_source_name("z.dll")
    assert (source_kind("a.lib"), source_kind("a.DEF"), source_kind("a.json")) == (
        "import library", "module-definition file", "map")
