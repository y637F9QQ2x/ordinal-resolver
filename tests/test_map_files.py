"""Map files on disk: reading map sources and saving maps (ordinal_resolver.map_files)."""

import os
import sys
from pathlib import Path

import pytest

from ordinal_resolver import map_files
from ordinal_resolver.core import map_sources
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable, build_from_pe
from ordinal_resolver.map_files import load_map_file, load_map_source, read_limited, save_map_file
from pdb_synth import archive, member, short_import
from pe_synth import build_pe, named

def _document():
    return MapDocument.create([
        MapTable.create("ws2_32", "x64", {500: "WEP64"}),
        MapTable.create("ws2_32", "any", {19: "send", 23: "socket", 500: "WEP"}),
        MapTable.create("mfc42", "x86", {1575: "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"}),
    ], "unit test")


# ------------------------------------------------------------------ files


@pytest.mark.parametrize("name,compressed", [("map.json", False), ("map.json.gz", True), ("MAP.JSON.GZ", True)])
def test_save_and_load_map_file(tmp_path, name, compressed):
    path = tmp_path / name
    written = save_map_file(path, _document())
    blob = path.read_bytes()
    assert written == len(blob) and (blob[:2] == b"\x1f\x8b") == compressed
    assert load_map_file(path) == _document() and load_map_file(str(path)) == _document()
    assert [p.name for p in tmp_path.iterdir()] == [name]  # no temporary files left behind


def test_save_map_file_explicit_compression(tmp_path):
    path = tmp_path / "map.json"
    save_map_file(path, _document(), compressed=True)
    assert path.read_bytes()[:2] == b"\x1f\x8b" and load_map_file(path) == _document()


def test_save_map_file_overwrites_an_existing_file(tmp_path):
    path = tmp_path / "map.json.gz"
    path.write_bytes(b"an older, longer file that the save dialog agreed to replace" * 100)
    written = save_map_file(path, _document())
    assert path.stat().st_size == written and load_map_file(path) == _document()
    smaller = MapDocument.create([MapTable.create("m", "any", {1: "one"})])
    save_map_file(path, smaller)
    assert load_map_file(path) == smaller and [p.name for p in tmp_path.iterdir()] == ["map.json.gz"]


def test_failed_save_leaves_no_temporary_file(tmp_path, monkeypatch):
    def broken_open(path, mode="r", *args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(map_files, "open", broken_open, raising=False)
    with pytest.raises(OSError, match="disk full"):
        save_map_file(tmp_path / "map.json", _document())
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["map.json", "map.json.gz"])
def test_failed_save_never_leaves_a_map_that_reads_as_valid(tmp_path, monkeypatch, name):
    real_open = open

    class HalfWritten:
        def __init__(self, path, mode):
            self.handle = real_open(path, mode)

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            self.handle.close()
            return False

        def write(self, blob):
            self.handle.write(blob[: len(blob) // 2])
            raise OSError("disk full")

    monkeypatch.setattr(map_files, "open", HalfWritten, raising=False)
    path = tmp_path / name
    with pytest.raises(OSError, match="disk full"):
        save_map_file(path, _document())
    monkeypatch.undo()
    with pytest.raises(ParseError):
        load_map_file(path)


def test_read_limited(tmp_path):
    path = tmp_path / "blob"
    path.write_bytes(b"x" * 100)
    assert read_limited(path, 100) == b"x" * 100
    with pytest.raises(ParseError, match="larger than 99 bytes"):
        read_limited(path, 99)
    with pytest.raises(OSError):
        read_limited(tmp_path / "missing", 10)


def test_read_limited_rejects_an_oversize_file_before_reading_it(tmp_path, monkeypatch):
    # A 1 GiB limit (program databases) must not mean reading 1 GiB of a larger file only to reject it.
    path = tmp_path / "big"
    path.write_bytes(b"x" * 4096)
    reads = []
    real_open = open

    class Handle:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            self.handle.close()

        def fileno(self):
            return self.handle.fileno()

        def read(self, size=-1):
            reads.append(size)
            return self.handle.read(size)

    monkeypatch.setattr(map_files, "open", lambda *args, **kwargs: Handle(real_open(*args, **kwargs)), raising=False)
    with pytest.raises(ParseError, match="larger than 100 bytes"):
        read_limited(path, 100)
    assert reads == []
    assert read_limited(path, 4096) == b"x" * 4096 and reads == [4097]


# ------------------------------------------------------------------ map sources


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
    monkeypatch.undo()
    monkeypatch.setattr(map_files, "MAX_LIBRARY_BYTES", 10)  # the read itself stops at the library limit
    with pytest.raises(ParseError, match="larger than 10 bytes"):
        load_map_source(big)
    with pytest.raises(OSError):
        load_map_source(tmp_path / "missing.json")


# ------------------------------------------------------------------ nothing is bundled


def test_no_ordinal_maps_ship_with_the_plugin():
    # Ordinal-to-name data extracted from vendor files is not redistributed: every map comes from a file the
    # user configured or chose (import libraries, .def files, DLLs with their PDB, or exported map files).
    package = Path(map_files.__file__).resolve().parent
    assert not (package / "core" / "data").exists() and not (package / "data").exists()
    assert not [p for p in package.rglob("*") if p.suffix.lower() in (".gz", ".json", ".lib", ".def", ".pdb")]
    assert not [name for name in dir(map_files) if "bundled" in name.lower()]
    assert map_files.__all__ == ["load_map_file", "load_map_source", "read_limited", "save_map_file"]


# Opt-in: these read the host's own Windows files (System32/SysWOW64, the installed SDK), whose builds
# differ between machines and CI runners. Set ORDINAL_RESOLVER_REAL_BINARIES=1 to run them.
REAL_BINARIES = pytest.mark.skipif(not os.environ.get("ORDINAL_RESOLVER_REAL_BINARIES"),
                                   reason="opt-in: parses uncontrolled system binaries")


def _sdk_um():
    program_files = os.environ.get("ProgramFiles(x86)", "")
    kits = Path(program_files, "Windows Kits", "10", "Lib") if program_files else None
    versions = sorted(kits.glob("10.*/um/x64/ws2_32.lib")) if kits is not None and kits.is_dir() else []
    if sys.platform != "win32" or not versions:
        pytest.skip("Windows SDK import libraries not available")
    return versions[-1].parent.parent


def _windows_file(*parts):
    root = os.environ.get("SystemRoot", "")
    path = Path(root).joinpath(*parts) if root else None
    if sys.platform != "win32" or path is None or not path.is_file():
        pytest.skip(f"{path} not available")
    return path


@REAL_BINARIES
@pytest.mark.parametrize("folder,arch", [("System32", "x64"), ("SysWOW64", "x86")])
@pytest.mark.parametrize("module", ["ws2_32", "wsock32", "oleaut32"])
def test_sdk_import_libraries_agree_with_the_installed_dll(folder, arch, module):
    """The user's own SDK import library, read as an 'Extra ordinal maps' entry, names what the DLL exports."""
    document = load_map_source(_sdk_um() / arch / f"{module}.lib")
    table = document.ordinal_map(arch, [module], origin="sdk")
    names = build_from_pe(module, _windows_file(folder, f"{module}.dll").read_bytes())
    shared = [key for key in table if key in names]
    assert shared, "no overlap with the installed DLL"
    assert all(table[key] == names[key] for key in shared)


def test_failed_save_survives_a_failing_cleanup(tmp_path, monkeypatch):
    # Nothing is cleaned up any more (the map is written in place), so a failed write reports its own error.
    def broken_open(path, mode="r", *args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(map_files, "open", broken_open, raising=False)
    with pytest.raises(OSError, match="disk full"):
        save_map_file(tmp_path / "map.json", _document())
