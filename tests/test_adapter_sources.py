"""Where the adapter finds ordinal maps: DLLs (by architecture and file name), map files, forwarders, aliases."""

import dataclasses
import gc
import os
import weakref

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable
from ordinal_resolver.map_files import save_map_file
from pdb_synth import archive, member, short_import
from pe_synth import Export, build_pe, named
from fake_views import IAT, make_view
from sample_maps import options as with_sample
from sample_maps import path as sample_map


def write_dll(path, exports, dll_name, **kwargs):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_pe(exports, dll_name=dll_name, **kwargs).data)
    return str(path)


# ------------------------------------------------------------------ architecture checks


def test_search_path_dll_of_another_architecture_is_skipped(tmp_path):
    x64 = write_dll(tmp_path / "System32" / "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    write_dll(tmp_path / "SysWOW64" / "ws2_32.dll", [named(77, "From32")], "WS2_32.dll")
    options = with_sample(dll_search_paths=(str(tmp_path / "System32"), str(tmp_path / "SysWOW64")))
    bv = make_view()  # x86
    sources = adapter.load_maps(bv, ["ws2_32"], options)
    assert sources.maps.lookup("ws2_32", 77) == "From32"
    assert any(e.startswith(f"{x64} is x64 but the view is x86; skipped") for e in sources.errors)
    outcome = adapter.resolve_view(bv, options)
    assert bv.get_symbol_at(IAT + 12).raw_name == "From32" and outcome.applied.renamed == 8


def test_only_wrong_architecture_dlls_leave_the_module_unresolved(tmp_path):
    write_dll(tmp_path / "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    options = adapter.Options(dll_search_paths=(str(tmp_path),))
    sources = adapter.load_maps(make_view(), ["ws2_32"], options)
    assert sources.maps.lookup("ws2_32", 77) is None
    assert any("ws2_32.dll not found (for x86) in:" in d for d in sources.notes)


def test_unknown_view_architecture_accepts_any_dll(tmp_path):
    write_dll(tmp_path / "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    sources = adapter.load_maps(make_view(arch=None), ["ws2_32"],
                                adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert sources.maps.lookup("ws2_32", 77) == "From64"


def test_chosen_dll_of_another_architecture(tmp_path):
    dll = write_dll(tmp_path / "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    refused = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(), dll)
    assert refused.maps.lookup("ws2_32", 77) is None and "skipped" in refused.errors[0]
    allowed = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(), dll, allow_arch_mismatch=True)
    assert allowed.maps.lookup("ws2_32", 77) == "From64" and "used anyway as you confirmed" in allowed.errors[0]


def test_missing_and_unmatched_search_paths_are_reported(tmp_path):
    options = adapter.Options(dll_search_paths=(str(tmp_path / "nowhere"), str(tmp_path), " "))
    sources = adapter.load_maps(make_view(), ["ws2_32"], options)
    assert f"DLL search path {tmp_path / 'nowhere'} does not exist or is not a directory" in sources.errors
    note = [d for d in sources.notes if "not found" in d]
    assert note == [f"ws2_32.dll not found (for x86) in: {tmp_path / 'nowhere'}, {tmp_path}"]


# ------------------------------------------------------------------ file names


def test_find_dll_tries_the_import_file_name_and_every_pe_extension(tmp_path):
    (tmp_path / "WINSPOOL.DRV").write_bytes(b"x")
    (tmp_path / "control.OCX").write_bytes(b"x")
    (tmp_path / "ntoskrnl.exe").write_bytes(b"x")
    assert os.path.basename(adapter.find_dll(str(tmp_path), "winspool", ["WINSPOOL.DRV"])).lower() == "winspool.drv"
    assert os.path.basename(adapter.find_dll(str(tmp_path), "winspool")).lower() == "winspool.drv"
    assert os.path.basename(adapter.find_dll(str(tmp_path), "control")).lower() == "control.ocx"
    assert os.path.basename(adapter.find_dll(str(tmp_path), "ntoskrnl")).lower() == "ntoskrnl.exe"
    # A file name of another module is ignored.
    assert adapter.find_dll(str(tmp_path), "absent", ["WINSPOOL.DRV"]) is None


def test_find_dll_prefers_the_import_file_name(tmp_path, monkeypatch):
    for name in ("Vendor.DLL", "vendor.ocx"):
        (tmp_path / name).write_bytes(b"x")
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False)  # force the directory scan
    assert os.path.basename(adapter.find_dll(str(tmp_path), "vendor", ["VENDOR.OCX"])) == "vendor.ocx"
    assert os.path.basename(adapter.find_dll(str(tmp_path), "vendor")) == "Vendor.DLL"


def test_inspected_dlls_keep_no_file_bytes(tmp_path):
    dll = write_dll(tmp_path / "ws2_32.dll", [named(77, "WSAFromTheDll")], "WS2_32.dll")
    info = adapter.inspect_dll(dll)
    assert [f.name for f in dataclasses.fields(info)] == ["path", "directory", "modules"]
    assert not any(isinstance(getattr(info, f.name), (bytes, bytearray, memoryview))
                   for f in dataclasses.fields(info))
    assert info.modules == ("ws2_32",) and info.arch == "x86"


def test_damaged_dll_export_tables_are_logged_and_reported(tmp_path):
    built = build_pe([named(77, "FromDll"), named(78, "Kept")], dll_name="WS2_32.dll")
    dll = tmp_path / "ws2_32.dll"
    dll.write_bytes(built.patched("name_pointers", "<I", 0x7FFF0000))  # name #0 ("FromDll") cannot be read
    bv = make_view(imports=(("WS2_32.dll", 77), ("WS2_32.dll", 78)))
    bn.LOG.clear()
    sources = adapter.load_maps(bv, ["ws2_32"], adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert sources.maps.lookup("ws2_32", 78) == "Kept" and sources.maps.lookup("ws2_32", 77) is None
    damaged = [e for e in sources.errors if "name #0 unreadable" in e]
    assert len(damaged) == 1 and damaged[0].startswith(str(dll))
    assert ("warn", damaged[0], adapter.LOGGER) in bn.LOG
    # The DLL chosen in "Resolve Ordinal Imports Using DLL..." reports it too.
    chosen = adapter.load_maps(bv, ["ws2_32"], adapter.Options(), str(dll))
    assert [e for e in chosen.errors if "name #0 unreadable" in e] == damaged
    outcome = adapter.resolve_view(bv, adapter.Options(dll_search_paths=(str(tmp_path),)), dry_run=True)
    assert damaged[0] in outcome.sources.errors
    # An intact DLL adds no problem.
    dll.write_bytes(built.data)
    assert adapter.load_maps(bv, ["ws2_32"], adapter.Options(dll_search_paths=(str(tmp_path),))).errors == []


def test_skipped_import_library_objects_are_logged_and_reported(tmp_path):
    library = tmp_path / "ws2_32.lib"
    library.write_bytes(archive(member(b"w/", short_import(0x14C, "_FromLib@0", "WS2_32.dll", 77, 0)),
                                member(b"o/", short_import(0x1234, "f", "WS2_32.dll", 78, 0))))
    bv = make_view(imports=(("WS2_32.dll", 77),))
    expected = "ws2_32.lib: 1 import-by-ordinal object(s) skipped (unknown machine)"
    bn.LOG.clear()
    configured = adapter.load_maps(bv, ["ws2_32"], adapter.Options(map_paths=(str(library),)))
    assert configured.maps.lookup("ws2_32", 77) == "FromLib" and configured.errors == [expected]
    assert ("warn", expected, adapter.LOGGER) in bn.LOG
    chosen = adapter.load_maps(bv, ["ws2_32"], adapter.Options(), str(library))
    assert chosen.maps.lookup("ws2_32", 77) == "FromLib" and chosen.errors == [expected]


def test_each_search_directory_is_listed_once_per_run(tmp_path, monkeypatch):
    first, second = tmp_path / "first", tmp_path / "second"
    for directory in (first, second):
        directory.mkdir()
        (directory / "readme.txt").write_bytes(b"x")
    write_dll(second / "Vendor19.Dll", [named(1, "VendorOne")], "vendor19.dll")
    listed = []
    real_scandir = os.scandir

    def scandir(path):
        listed.append(os.path.basename(path))
        return real_scandir(path)

    monkeypatch.setattr(adapter.os, "scandir", scandir)
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False)  # case-sensitive file system: scan
    modules = [f"vendor{index:02}" for index in range(20)]
    options = adapter.Options(dll_search_paths=(str(first), str(second)))
    sources = adapter.load_maps(make_view(), modules, options)
    assert sorted(listed) == ["first", "second"]
    assert sources.maps.lookup("vendor19", 1) == "VendorOne"


def test_dlls_are_looked_up_for_a_limited_number_of_modules(tmp_path, monkeypatch):
    for name in ("a", "b", "c"):
        write_dll(tmp_path / f"{name}.dll", [named(1, f"{name}_one")], f"{name}.dll")
    monkeypatch.setattr(adapter, "MAX_DLL_MODULES", 2)
    sources = adapter.load_maps(make_view(), ["c", "b", "a"], adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert sources.maps.lookup("a", 1) == "a_one" and sources.maps.lookup("b", 1) == "b_one"
    assert sources.maps.lookup("c", 1) is None
    assert "3 modules to name; DLLs were looked up for the first 2 (alphabetically) only, the maps cover them all" \
        in sources.notes


def test_import_file_names_come_from_loader_metadata_and_external_libraries():
    bv = make_view()
    bv.add_external_library("WINSPOOL.DRV")
    names = adapter.import_file_names(bv)
    assert names["ws2_32"] == ["WS2_32.dll"] and names["mfc42"] == ["MFC42.DLL"]
    assert names["winspool"] == ["WINSPOOL.DRV"]


def test_drv_import_is_resolved_from_a_search_path(tmp_path):
    write_dll(tmp_path / "WINSPOOL.DRV", [named(125, "EnumPrinterDataW")], "WINSPOOL.DRV")
    bv = make_view(imports=(("WINSPOOL.DRV", 125),))
    adapter.resolve_view(bv, adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert bv.get_symbol_at(IAT).raw_name == "EnumPrinterDataW"


# ------------------------------------------------------------------ external libraries, binary location, project


def test_project_file_backing_an_external_library_is_used(tmp_path):
    dll = write_dll(tmp_path / "deps" / "ws2_32.dll", [named(77, "FromProject")], "WS2_32.dll")
    bv = make_view()
    bv.add_external_library("WS2_32.dll", bn.ProjectFile("ws2_32.dll", dll))
    sources = adapter.load_maps(bv, ["ws2_32"], adapter.Options())
    assert sources.maps.lookup("ws2_32", 77) == "FromProject" and sources.maps.origin("ws2_32", 77) == dll
    missing = make_view()
    missing.add_external_library("WS2_32.dll", bn.ProjectFile("ws2_32.dll", str(tmp_path / "gone.dll")))
    missing.add_external_library("MFC42.DLL", None)
    assert adapter.load_maps(missing, ["ws2_32"], adapter.Options()).maps.lookup("ws2_32", 77) is None


class BrokenLibrary:
    @property
    def name(self):
        raise RuntimeError("stale handle")


def test_broken_external_libraries_are_ignored():
    bv = make_view()
    bv.get_external_libraries = lambda: [BrokenLibrary()]
    assert adapter.import_file_names(bv)["ws2_32"] == ["WS2_32.dll"]
    assert adapter.load_maps(bv, ["ws2_32"], with_sample()).maps.lookup("ws2_32", 23) == "socket"

    def explode():
        raise RuntimeError("no API")

    bv.get_external_libraries = explode
    assert adapter.import_file_names(bv)["ws2_32"] == ["WS2_32.dll"]


def test_dlls_next_to_the_binary_and_in_its_project(tmp_path):
    sample = tmp_path / "case" / "sample.exe"
    sample.parent.mkdir()
    sample.write_bytes(b"MZ")
    write_dll(tmp_path / "case" / "ws2_32.dll", [named(77, "NextToBinary")], "WS2_32.dll")
    project_dll = write_dll(tmp_path / "project" / "f00d.bin", [named(1575, "FromProjectFile")], "MFC42.DLL")
    bv = make_view()
    bv.file.original_filename = str(sample)
    bv.file.project = bn.Project([bn.ProjectFile("MFC42.DLL", project_dll), bn.ProjectFile("ignored", "")])
    off = adapter.load_maps(bv, ["ws2_32", "mfc42"], adapter.Options())
    assert off.maps.lookup("ws2_32", 77) is None  # the option is off by default
    sources = adapter.load_maps(bv, ["ws2_32", "mfc42"], adapter.Options(search_binary_location=True))
    assert sources.maps.lookup("ws2_32", 77) == "NextToBinary"
    assert sources.maps.lookup("mfc42", 1575) == "FromProjectFile"


def test_binary_location_survives_odd_views(tmp_path):
    class NoProject:
        file = None

        @property
        def project(self):
            raise RuntimeError("no project API")

    assert adapter._binary_locations(NoProject()) == ([], {})

    class BadFiles:
        @property
        def files(self):
            raise RuntimeError("project closed")

    bv = make_view()
    bv.file.project = BadFiles()
    bv.file.original_filename = str(tmp_path / "sample.exe")
    assert adapter._binary_locations(bv) == ([str(tmp_path)], {})


# ------------------------------------------------------------------ map files: import libraries, .def files, caps


def test_map_paths_accept_import_libraries_and_def_files(tmp_path):
    maps = tmp_path / "maps"
    maps.mkdir()
    (maps / "ws2_32.lib").write_bytes(archive(member(b"w/", short_import(0x14C, "_FromLib@0", "WS2_32.dll", 77, 0))))
    (maps / "mfc42.def").write_bytes(b"LIBRARY MFC42\nEXPORTS\n FromDef @9999\n")
    (maps / "readme.txt").write_bytes(b"ignored")
    sources = adapter.load_maps(make_view(), ["ws2_32", "mfc42"], adapter.Options(map_paths=(str(maps),)))
    assert sources.maps.lookup("ws2_32", 77) == "FromLib" and sources.maps.lookup("mfc42", 9999) == "FromDef"
    assert sources.maps.origin("ws2_32", 77) == str(maps / "ws2_32.lib")


def test_map_files_for_another_architecture_are_reported(tmp_path):
    path = tmp_path / "exported.json.gz"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "x64", {77: "From64"}),
                                            MapTable.create("unrelated", "x64", {1: "x"})]))
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(str(path),)))
    assert sources.maps.lookup("ws2_32", 77) is None
    assert f"{path} has tables for x64 only; none applies to this x86 view" in sources.errors
    other = tmp_path / "other.json"
    save_map_file(other, MapDocument.create([MapTable.create("unrelated", "x64", {1: "x"})]))
    assert not any("none applies" in e for e in
                   adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(str(other),))).errors)


def test_truncated_map_directories_are_reported(tmp_path, monkeypatch):
    for name in ("a.json", "b.json", "c.json"):
        save_map_file(tmp_path / name, MapDocument.create([MapTable.create("ws2_32", "any", {1: name})]))
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 2)
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(str(tmp_path),)))
    assert f"{tmp_path}: 3 map files, only the first 2 (alphabetically) are read" in sources.errors
    assert sources.maps.lookup("ws2_32", 1) == "a.json"


def test_unlistable_map_directories_are_reported(tmp_path, monkeypatch):
    def refuse(path):
        raise PermissionError("denied")

    monkeypatch.setattr(adapter.os, "listdir", refuse)
    warnings = []
    assert list(adapter.iter_map_files([str(tmp_path)], warnings)) == []
    assert warnings == [f"{tmp_path}: cannot list the directory (denied)"]


def test_chosen_import_library_and_def(tmp_path):
    lib = tmp_path / "net.lib"
    lib.write_bytes(archive(member(b"w/", short_import(0x8664, "From64Lib", "WS2_32.dll", 77, 0))))
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(), str(lib))
    assert sources.maps.lookup("ws2_32", 77) is None
    assert f"{lib} has tables for x64 only; none applies to this x86 view" in sources.errors
    deffile = tmp_path / "copy.def"
    deffile.write_bytes(b"LIBRARY net_copy\nEXPORTS\n FromDef @77\n")
    unmatched = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(), str(deffile))
    assert any("names net_copy, which this view does not import by ordinal" in e for e in unmatched.errors)
    aliased = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(), str(deffile), dll_module="ws2_32")
    assert aliased.maps.lookup("ws2_32", 77) == "FromDef"
    assert aliased.descriptions[0].startswith(f"{deffile} (chosen module-definition file; net_copy/ws2_32)")


def test_probe_source(tmp_path):
    dll = write_dll(tmp_path / "copy.dll", [named(1, "x")], "WS2_32.dll", pe32_plus=True)
    assert adapter.probe_source(dll) == (("copy", "ws2_32"), "x64")
    lib = tmp_path / "net.lib"
    lib.write_bytes(archive(member(b"w/", short_import(0x8664, "F", "WS2_32.dll", 77, 0))))
    assert adapter.probe_source(str(lib)) == (("ws2_32",), "")
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"{")
    with pytest.raises(ParseError):
        adapter.probe_source(str(bad))


# ------------------------------------------------------------------ forwarders and aliases


def test_by_name_forwarders_name_ordinal_only_exports(tmp_path):
    write_dll(tmp_path / "shlwapi.dll", [named(1, "Plain"), Export(2, forwarder="USER32.AppendMenuW")],
              "SHLWAPI.dll")
    sources = adapter.load_maps(make_view(), ["shlwapi"], adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert sources.maps.lookup("shlwapi", 2) == "AppendMenuW"
    assert any("1 ordinal-only forwarder(s) named after their target" in d for d in sources.descriptions)


def test_chosen_dll_with_forwarders(tmp_path):
    dll = write_dll(tmp_path / "shlwapi.dll", [Export(9000, forwarder="USER32.AppendMenuW"),
                                               Export(9001, forwarder="WS2_32.#23")], "SHLWAPI.dll")
    sources = adapter.load_maps(make_view(), ["shlwapi"], with_sample(), dll)
    assert sources.maps.lookup("shlwapi", 9000) == "AppendMenuW"
    assert sources.maps.lookup("shlwapi", 9001) == "socket"  # through the ws2_32 table of the map file
    assert "1 ordinal-only forwarder(s) named after their target" in sources.descriptions[0]


def test_by_ordinal_forwarders_are_named_through_the_target_map(tmp_path):
    write_dll(tmp_path / "wsock32.dll", [Export(3000, forwarder="WS2_32.#23"), Export(3001, forwarder="WS2_32.#9999"),
                                         Export(3002, forwarder="WSOCK32.#3000")], "WSOCK32.dll")
    bv = make_view(imports=(("WSOCK32.dll", 3000), ("WSOCK32.dll", 3002)))
    sources = adapter.load_maps(bv, ["wsock32"], with_sample(dll_search_paths=(str(tmp_path),)))
    # ws2_32 is loaded because the forwarder targets it, even though the view does not import it.
    assert sources.maps.lookup("wsock32", 3000) == "socket"
    assert sources.maps.lookup("wsock32", 3002) == "socket"  # a chain of two forwarders
    assert sources.maps.lookup("wsock32", 3001) is None
    origin = sources.maps.origin("wsock32", 3000)
    assert origin.endswith(f"forwarded to ws2_32!#23 ({sample_map()})") and "wsock32.dll" in origin.lower()
    assert any("forwarded by ordinal, named through the target module's map" in d for d in sources.notes)


def test_by_ordinal_forwarders_above_ordinal_65535_do_not_abort_the_run(tmp_path):
    # Base 0xFFFF puts the forwarder at exporter ordinal 0x10000, which used to raise ValueError.
    write_dll(tmp_path / "wsock32.dll", [named(0xFFFF, "x"), Export(0x10000, forwarder="WS2_32.#23")],
              "WSOCK32.dll", base=0xFFFF)
    bv = make_view(imports=(("WSOCK32.dll", 3), ("WS2_32.dll", 23)))
    options = with_sample(dll_search_paths=(str(tmp_path),))
    sources = adapter.load_maps(bv, ["wsock32", "ws2_32"], options)
    assert sources.maps.lookup("wsock32", 0xFFFF) == "x" and sources.maps.lookup("ws2_32", 23) == "socket"
    adapter.resolve_view(bv, options, dry_run=True)
    adapter.resolve_view(bv, options)
    assert bv.get_symbol_at(IAT + 4).raw_name == "socket"


def test_inspected_export_directories_are_not_kept_for_the_whole_run(tmp_path, monkeypatch):
    # A 64K-slot export table costs about 11 MB as objects; up to 1024 DLLs are inspected in one run.
    write_dll(tmp_path / "ws2_32.dll", [named(77, "FromDll")], "WS2_32.dll")
    write_dll(tmp_path / "wsock32.dll", [named(3, "Other")], "WSOCK32.dll")
    directories, alive = [], []
    original = adapter.inspect_dll

    def tracking(path, *args, **kwargs):
        gc.collect()
        alive.append(sum(ref() is not None for ref in directories))
        info = original(path, *args, **kwargs)
        directories.append(weakref.ref(info.directory))
        return info

    monkeypatch.setattr(adapter, "inspect_dll", tracking)
    bv = make_view(imports=(("WS2_32.dll", 77), ("WSOCK32.dll", 3)))
    sources = adapter.load_maps(bv, ["ws2_32", "wsock32"], adapter.Options(dll_search_paths=(str(tmp_path),)))
    assert sources.maps.lookup("ws2_32", 77) == "FromDll" and sources.maps.lookup("wsock32", 3) == "Other"
    assert len(alive) == 2 and alive == [0, 0]


def test_module_aliases(tmp_path):
    bv = make_view(imports=(("ws2_old.dll", 23),))
    options = with_sample(module_aliases=(("WS2_OLD.dll", "ws2_32"), ("same", "same"), ("", "x")))
    sources = adapter.load_maps(bv, ["ws2_old"], options)
    assert sources.maps.lookup("ws2_old", 23) == "socket"
    assert sources.maps.origin("ws2_old", 23) == f"{sample_map()} via alias ws2_old=ws2_32"
    assert any(d.startswith("module alias ws2_old = ws2_32: ") for d in sources.notes)
    adapter.resolve_view(bv, options)
    assert bv.get_symbol_at(IAT).raw_name == "socket"


def test_aliases_carry_candidates(tmp_path):
    path = tmp_path / "mfc.json"
    save_map_file(path, MapDocument.create([MapTable.create("mfc42", "x86", {}, candidates={300: ["A", "B"]})]))
    options = adapter.Options(map_paths=(str(path),), module_aliases=(("mfcold", "mfc42"),))
    sources = adapter.load_maps(make_view(), ["mfcold"], options)
    assert sources.maps.candidates("mfcold", 300) == ("A", "B")
    assert sources.maps.candidate_origin("mfcold", 300) == f"{path} via alias mfcold=mfc42"


def test_verify_map_covers_modules_imported_by_ordinal():
    sources = adapter.load_maps(make_view(), [], with_sample(), verify_modules=["oleaut32"])
    assert sources.verify.lookup("oleaut32", 2) == "SysAllocString" and len(sources.maps) == 0
    assert sources.verify.origin("oleaut32", 2) == sample_map()
    assert sources.verify.lookup("ws2_32", 23) is None  # only the modules asked for
    assert adapter.load_maps(make_view(), [], adapter.Options(), verify_modules=["oleaut32"]).verify is None


def test_verify_map_follows_the_view_architecture(tmp_path):
    path = tmp_path / "mfc.json"
    save_map_file(path, MapDocument.create([MapTable.create("mfc42", "x64", {5: "Five64"}),
                                            MapTable.create("mfc42", "any", {5: "FiveAny", 6: "Six"})]))
    configured = adapter.Options(map_paths=(str(path),))
    x86 = adapter.load_maps(make_view(), [], configured, verify_modules=["mfc42"]).verify
    x64 = adapter.load_maps(make_view(arch="x86_64"), [], configured, verify_modules=["mfc42"]).verify
    assert (x86.lookup("mfc42", 5), x64.lookup("mfc42", 5), x64.lookup("mfc42", 6)) == ("FiveAny", "Five64", "Six")
    broken = tmp_path / "broken.json"
    broken.write_bytes(b"{")
    unreadable = adapter.load_maps(make_view(), [], adapter.Options(map_paths=(str(broken),)), verify_modules=["x"])
    assert unreadable.verify is None and unreadable.errors
