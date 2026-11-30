"""Reading map documents, import libraries and .def files through one entry point (core.map_sources)."""

import pytest

from ordinal_resolver.core import map_sources
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.map_sources import is_map_source_name, load_map_source, source_kind
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable, save_map_file
from pdb_synth import archive, member, short_import
from pe_synth import build_pe, named


def test_map_documents(tmp_path):
    path = tmp_path / "net.json.gz"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {23: "socket"})]))
    assert load_map_source(path).tables[0].as_dict() == {23: "socket"}


def test_import_libraries(tmp_path):
    path = tmp_path / "vendor.lib"
    path.write_bytes(archive(member(b"v/", short_import(0x8664, "VendorInit", "VENDOR.dll", 1, 0))))
    document = load_map_source(path)
    assert [(t.module, t.arch, t.as_dict()) for t in document.tables] == [("vendor", "x64", {1: "VendorInit"})]
    assert "vendor.lib" in document.source and document.tables[0].source == "import library vendor.lib"


def test_import_library_without_lib_extension_is_recognised_by_content(tmp_path):
    path = tmp_path / "vendor.bin"
    path.write_bytes(archive(member(b"v/", short_import(0x14C, "_VendorInit@0", "VENDOR.dll", 1, 0))))
    assert load_map_source(path).tables[0].as_dict() == {1: "VendorInit"}


def test_def_files(tmp_path):
    path = tmp_path / "Widgets.def"
    path.write_bytes(b"EXPORTS\n WidgetCreate @1\n")
    document = load_map_source(path)
    assert [(t.module, t.arch, t.as_dict()) for t in document.tables] == [("widgets", "any", {1: "WidgetCreate"})]


def test_pe_images_get_a_helpful_error(tmp_path):
    path = tmp_path / "ws2_32.json"
    path.write_bytes(build_pe([named(1, "x")]).data)
    with pytest.raises(ParseError, match="DLL search paths"):
        load_map_source(path)


def test_size_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(map_sources, "MAX_FILE_BYTES", 10)
    big = tmp_path / "big.lib"
    big.write_bytes(b"x" * 20)
    with pytest.raises(ParseError, match="larger than 10 bytes"):
        load_map_source(big)
    monkeypatch.setattr(map_sources, "MAX_LIBRARY_BYTES", 10)
    with pytest.raises(ParseError, match="larger than 10 bytes"):
        load_map_source(big)
    with pytest.raises(OSError):
        load_map_source(tmp_path / "missing.json")


def test_names_and_kinds():
    assert is_map_source_name("A.JSON.GZ") and is_map_source_name("x.lib") and is_map_source_name("y.DEF")
    assert not is_map_source_name("z.dll")
    assert (source_kind("a.lib"), source_kind("a.DEF"), source_kind("a.json")) == (
        "import library", "module-definition file", "map")
