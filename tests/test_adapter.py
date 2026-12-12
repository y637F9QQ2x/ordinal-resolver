import json
import os

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable
from ordinal_resolver.core.planner import REASON_NO_MAP, build_plan
from ordinal_resolver.core.report import COMMENT_PREFIX
from ordinal_resolver.map_files import load_map_file, save_map_file
from fake_views import EXTERN, IAT, SOCKET_TYPE, make_view, names_at
from pdb_synth import GUID
from pe_synth import Export, build_pe, named
from sample_maps import MFC140U_256_X64, options
from sample_maps import path as sample_map


def state_part(bv, part):
    """One part ("renames", "tags", "type_libraries") of the versioned per-view state."""
    state = json.loads(bv.query_metadata(adapter.STATE_KEY))
    assert (state["format"], state["version"]) == (adapter.STATE_FORMAT, adapter.STATE_VERSION)
    return state[part]


# ------------------------------------------------------------------ reading the view


def test_collect_import_symbols():
    bv = make_view()
    collected = adapter.collect_import_symbols(bv)
    infos = [vs.info for vs in collected]
    assert [i.address for i in infos] == sorted(i.address for i in infos)
    iat = {i.name: i for i in infos if i.kind == "ImportAddressSymbol"}
    assert iat["Ordinal_WS2_32_23"].module_hint == "WS2_32" and iat["Ordinal_WS2_32_23"].ordinal_hint == 23
    assert iat["CreateFileW"].module_hint == "KERNEL32"
    extern = {i.name: i for i in infos if i.kind == "ExternalSymbol"}
    # The external namespace says nothing; the loader's SymbolExternalLibraryMapping metadata does.
    assert extern["Ordinal_MFC42_1575"].module_hint == "MFC42.DLL"
    assert [i.name for i in infos if i.kind == "FunctionSymbol"] == ["_start"]  # collected, ignored by the planner
    assert all(vs.symbol.raw_name == vs.info.name for vs in collected)


def test_collect_without_library_metadata():
    bv = make_view(extern_mapping=False)
    extern = [vs.info for vs in adapter.collect_import_symbols(bv) if vs.info.kind == "ExternalSymbol"]
    assert extern and all(i.module_hint == "" for i in extern)


def test_collect_ignores_malformed_library_metadata():
    bv = make_view(extern_mapping=False)
    bv.store_metadata("SymbolExternalLibraryMapping", ["not", "a", "dict"])
    assert adapter.collect_import_symbols(bv)
    bv.store_metadata("SymbolExternalLibraryMapping", {"Ordinal_WS2_32_23": 5})
    extern = [vs.info for vs in adapter.collect_import_symbols(bv) if vs.info.kind == "ExternalSymbol"]
    assert all(i.module_hint == "" for i in extern)


class NamespaceOnlyView(bn.BinaryView):
    """Answers symbol queries only when a namespace is given (exercises the per-namespace fallback)."""

    def get_symbols_of_type(self, sym_type, start=None, length=None, namespace=None):
        if namespace is None:
            return []
        return super().get_symbols_of_type(sym_type, start, length, namespace)


def test_collect_falls_back_to_per_namespace_queries():
    bv = make_view()
    view = NamespaceOnlyView(b"\0" * 16, arch="x86")
    view._auto_symbols = bv._auto_symbols
    found = {vs.info.name for vs in adapter.collect_import_symbols(view)}
    assert {"Ordinal_WS2_32_23", "CreateFileW"} <= found


class BrokenView(bn.BinaryView):
    def get_symbols_of_type(self, sym_type, start=None, length=None, namespace=None):
        raise RuntimeError("core went away")


def test_collect_survives_failing_queries():
    assert adapter.collect_import_symbols(BrokenView(b"", arch="x86")) == []
    assert any("could not list" in text for _level, text, _logger in bn.LOG)


@pytest.mark.parametrize("arch,platform,expected", [
    ("x86", None, "x86"), ("x86_64", None, "x64"), ("aarch64", None, "arm64"), ("thumb2", None, "arm"),
    (None, None, ""), ("weird", "windows-x86_64", "x64"),
])
def test_view_arch(arch, platform, expected):
    bv = bn.BinaryView(b"", arch=arch, platform=platform)
    assert adapter.view_arch(bv) == expected


# ------------------------------------------------------------------ resolving


def test_resolve_renames_iat_and_extern_symbols_with_a_map_file():
    bv = make_view()
    outcome = adapter.resolve_view(bv, options())
    applied = outcome.applied
    assert applied.renamed == 6 and applied.errors == [] and applied.skipped == []
    iat = names_at(bv, bn.SymbolType.ImportAddressSymbol)
    assert iat[IAT] == "socket" and iat[IAT + 4] == "send"
    assert iat[IAT + 8] == "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"
    assert iat[IAT + 12] == "Ordinal_WS2_32_77"  # not in any map: untouched
    assert iat[IAT + 0x100] == "CreateFileW"
    extern = names_at(bv, bn.SymbolType.ExternalSymbol)
    assert extern[EXTERN] == "socket" and extern[EXTERN + 8].startswith("?AfxWinInit")
    assert [u.name for u in outcome.plan.unresolved] == ["Ordinal_WS2_32_77", "Ordinal_WS2_32_77"]
    assert bv.undo_groups == 1 and bv.analysis_updates == 1
    assert outcome.sources.descriptions == [f"{sample_map()}: 11 relevant entries (11 new)"]


def test_renamed_symbols_keep_type_namespace_and_ordinal():
    bv = make_view()
    adapter.resolve_view(bv, options())
    socket = bv.get_symbol_at(IAT, "WS2_32")
    assert socket.type == bn.SymbolType.ImportAddressSymbol and not socket.auto
    assert str(socket.namespace) == "WS2_32" and socket.ordinal == 23
    assert socket.short_name == socket.full_name == socket.raw_name == "socket"
    extern = bv.get_symbol_at(EXTERN)
    assert extern.type == bn.SymbolType.ExternalSymbol and str(extern.namespace) == bn.EXTERNAL_NAMESPACE


def test_mangled_names_are_demangled_like_the_loader_does():
    bv = make_view()
    adapter.resolve_view(bv, options())
    mfc = bv.get_symbol_at(IAT + 8)
    assert mfc.raw_name == "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"
    assert mfc.short_name == "AfxWinInit" and mfc.full_name == "AfxWinInit()"


def test_types_comments_and_records():
    bv = make_view()
    adapter.resolve_view(bv, options())
    var = bv.get_data_var_at(IAT)
    assert isinstance(var.type, bn.PointerType) and var.type.target is SOCKET_TYPE and var.type.width == 4
    assert bv.get_data_var_at(EXTERN).type is SOCKET_TYPE
    assert bv.lookup_imported_object_library(IAT)[1] == "socket"
    assert bv.get_data_var_at(IAT + 4) is None  # no type library knows "send" in this view
    assert bv.get_comment_at(IAT) == f"{COMMENT_PREFIX} Ordinal_WS2_32_23 = ws2_32!#23 -> socket ({sample_map()})"
    assert bv.get_comment_at(EXTERN) == ""  # extern slots get no comment
    records = state_part(bv, "renames")
    assert len(records) == 6
    first = next(r for r in records if r["address"] == IAT)
    assert first == {"address": IAT, "kind": "ImportAddressSymbol", "old": "Ordinal_WS2_32_23", "new": "socket",
                     "module": "ws2_32", "ordinal": 23, "namespace": "WS2_32", "typed": True, "commented": True,
                     "source": sample_map(),
                     "type": {"applied": str(var.type), "previous": None, "from": "type library ws2_32.dll"}}


def test_options_turn_off_types_and_comments():
    bv = make_view()
    outcome = adapter.resolve_view(bv, options(apply_types=False, add_comments=False))
    assert outcome.applied.typed == 0 and outcome.applied.commented == 0 and bv.get_comment_at(IAT) == ""


def test_without_configured_sources_nothing_is_renamed():
    # No ordinal maps are bundled: every name comes from a map, import library, .def file or DLL the user gave.
    bv = make_view()
    outcome = adapter.resolve_view(bv, adapter.Options())
    assert outcome.applied.renamed == 0 and len(outcome.plan.unresolved) == 8
    assert {u.reason for u in outcome.plan.unresolved} == {REASON_NO_MAP}
    assert outcome.sources.descriptions == [] and outcome.sources.verify is None
    assert bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"


def test_user_comments_and_user_types_are_respected():
    bv = make_view()
    bv.set_comment_at(IAT, "my note")
    bv.define_user_data_var(EXTERN, bn.Type("void"))
    outcome = adapter.resolve_view(bv, options())
    assert bv.get_comment_at(IAT) == "my note"
    assert str(bv.get_data_var_at(EXTERN).type) == "void"
    # The socket IAT slot (type library) and both MFC symbols (demangled name); the user-typed extern is kept.
    assert outcome.applied.typed == 3


def test_dry_run_changes_nothing():
    bv = make_view()
    before = (bv._user_symbols.copy(), bv.metadata)
    outcome = adapter.resolve_view(bv, options(), dry_run=True)
    assert outcome.applied is None and len(outcome.plan.actions) == 6
    assert (bv._user_symbols, bv.metadata) == before and bv.undo_groups == 0


def test_second_run_finds_nothing_new_and_keeps_records():
    bv = make_view()
    adapter.resolve_view(bv, options())
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 0 and len(state_part(bv, "renames")) == 6


def test_x64_view_uses_x64_tables():
    bv = make_view(imports=(("MFC140U.dll", 256),), arch="x86_64")
    adapter.resolve_view(bv, options())
    assert bv.get_symbol_at(IAT).raw_name == MFC140U_256_X64


def test_unknown_architecture_uses_only_architecture_neutral_tables():
    bv = make_view(arch=None)
    outcome = adapter.resolve_view(bv, options())
    assert {a.new_name for a in outcome.plan.actions} == {"socket", "send"}  # no MFC table applies


def test_cancellation_stops_between_symbols():
    bv = make_view()
    calls = []
    renaming = []

    def stop():
        if not renaming:  # the steps before the renames poll too (see the tests below)
            return False
        calls.append(1)
        return len(calls) > 2

    def progress(text):
        if text.startswith("renaming"):
            renaming.append(text)

    outcome = adapter.resolve_view(bv, options(), should_stop=stop, progress=progress)
    assert outcome.applied.cancelled and outcome.applied.renamed == 2


def test_cancel_before_the_rename_step_changes_nothing(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("load_maps must not run after a cancel")

    monkeypatch.setattr(adapter, "load_maps", forbidden)
    bv = make_view()
    before = (bv._user_symbols.copy(), bv.metadata)
    outcome = adapter.resolve_view(bv, options(), should_stop=lambda: True)
    assert outcome.cancelled and outcome.applied is None and outcome.plan.actions == ()
    assert (bv._user_symbols, bv.metadata) == before and bv.undo_groups == 0


def test_cancel_while_the_maps_load(tmp_path, monkeypatch):
    search = tmp_path / "search"
    search.mkdir()
    for name in ("a", "b", "c"):
        write_dll(search / f"{name}.dll", [named(1, f"{name}_one")], f"{name}.dll")
    inspected = []
    real_inspect = adapter.inspect_dll

    def inspect(path, extra_modules=()):
        inspected.append(path)
        return real_inspect(path, extra_modules)

    monkeypatch.setattr(adapter, "inspect_dll", inspect)
    bv = make_view(imports=(("A.dll", 1), ("B.dll", 1), ("C.dll", 1)))
    outcome = adapter.resolve_view(bv, adapter.Options(dll_search_paths=(str(search),)),
                                   should_stop=lambda: bool(inspected))
    assert outcome.cancelled and len(inspected) == 1 and bv.undo_groups == 0
    maps = tmp_path / "maps"
    maps.mkdir()
    save_map_file(maps / "a.json", MapDocument.create([MapTable.create("a", "any", {1: "from_map"})]))
    loaded = []
    real_load = adapter.load_map_source
    monkeypatch.setattr(adapter, "load_map_source", lambda path: loaded.append(path) or real_load(path))
    with pytest.raises(adapter._Cancelled):
        adapter.load_maps(bv, ["a"], adapter.Options(map_paths=(str(maps),)), should_stop=lambda: True)
    assert loaded == []  # polled before the first map file


def test_apply_reports_missing_symbols_and_core_errors(monkeypatch):
    bv = make_view()
    collected = adapter.collect_import_symbols(bv)
    plan = build_plan([vs.info for vs in collected], adapter.load_maps(bv, ["ws2_32"], options()).maps)
    first = plan.actions[0]
    only = [vs for vs in collected if (vs.info.name, vs.info.address) == (first.old_name, first.address)]
    result = adapter.apply_plan(bv, plan, only, options())
    assert result.renamed == 1 and len(result.skipped) == len(plan.actions) - 1

    def refuse(sym):
        raise RuntimeError("read-only database")

    monkeypatch.setattr(bv, "define_user_symbol", refuse)
    result = adapter.apply_plan(bv, plan, collected, options())
    assert result.renamed == 0 and len(result.errors) == len(plan.actions)
    assert adapter.apply_plan(bv, build_plan([], {}), collected, options()).renamed == 0


def test_comment_failures_are_reported(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))

    def broken(addr, comment):
        raise RuntimeError("no comments today")

    monkeypatch.setattr(bv, "set_comment_at", broken)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 2 and any("no comments today" in e for e in outcome.applied.errors)


def test_type_application_failures_are_logged(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))

    def broken(addr, var_type, name=None):
        raise RuntimeError("bad type")

    monkeypatch.setattr(bv, "define_user_data_var", broken)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.typed == 0 and any("bad type" in text for _l, text, _g in bn.LOG)


def test_type_lookup_variants(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),), type_libraries=[])
    # Older API annotations promised (library, type) tuples: accept them.
    monkeypatch.setattr(bv, "import_library_object", lambda name, lib=None: (None, SOCKET_TYPE))
    assert adapter.resolve_view(bv, options()).applied.typed == 2
    bv = make_view(imports=(("WS2_32.dll", 23),))

    def failing(name, lib=None):
        raise RuntimeError("type library unavailable")

    monkeypatch.setattr(bv, "import_library_object", failing)
    assert adapter.resolve_view(bv, options()).applied.typed == 0


def test_without_architecture_no_pointer_type_is_built():
    bv = make_view(imports=(("WS2_32.dll", 23),), arch=None)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 2 and outcome.applied.typed == 1  # extern only
    assert bv.get_symbol_at(IAT).short_name == "socket"


def test_names_get_the_loader_prefix(tmp_path):
    path = tmp_path / "map.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {77: "9lives"})]))
    bv = make_view()
    adapter.resolve_view(bv, adapter.Options(map_paths=(str(path),)))
    assert bv.get_symbol_at(IAT + 12).raw_name == "_9lives"
    record = [r for r in state_part(bv, "renames") if r["address"] == IAT + 12][0]
    assert record["new"] == "_9lives"


def test_undo_group_falls_back_to_begin_and_commit(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    monkeypatch.setattr(bv, "undoable_transaction", None)
    adapter.resolve_view(bv, options())
    assert bv.undo_groups == 1 and bv.open_undo is None


def test_undo_group_without_any_undo_api(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    for name in ("undoable_transaction", "begin_undo_actions", "commit_undo_actions"):
        monkeypatch.setattr(bv, name, None)
    assert adapter.resolve_view(bv, options()).applied.renamed == 2


def test_undo_group_commit_without_state(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    monkeypatch.setattr(bv, "undoable_transaction", None)
    monkeypatch.setattr(bv, "begin_undo_actions", None)
    commits = []
    monkeypatch.setattr(bv, "commit_undo_actions", lambda *args: commits.append(args))
    adapter.resolve_view(bv, options())
    assert commits == [()]


def test_demangling_failures_keep_the_raw_name(monkeypatch):
    from binaryninja import demangle

    def explode(arch, name, options=False):
        raise RuntimeError("demangler crashed")

    monkeypatch.setattr(demangle, "demangle_ms", explode)
    bv = make_view(imports=(("MFC42.DLL", 1575),))
    adapter.resolve_view(bv, options())
    symbol = bv.get_symbol_at(IAT)
    assert symbol.short_name == symbol.raw_name == "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"


@pytest.mark.parametrize("result,short,full", [
    ((None, "??0Odd@@QAE@XZ"), "??0Odd@@QAE@XZ", "??0Odd@@QAE@XZ"),  # legacy failure contract
    ((None, ["Ns", "Odd"]), "Ns::Odd", "Ns::Odd"),
    ((None, "Plain"), "Plain", "Plain"),
    ((None, bn.QualifiedName(["A", "B"])), "A::B", "A::B"),
    ((bn.Type("t", "(int)"), ["F"]), "F", "F(int)"),
    ((object(), ["F"]), "F", "F"),  # a type object that cannot print itself
    (None, "??0Odd@@QAE@XZ", "??0Odd@@QAE@XZ"),
])
def test_demangle_result_shapes(monkeypatch, result, short, full):
    from binaryninja import demangle

    monkeypatch.setattr(demangle, "demangle_ms", lambda arch, name, options=False: result)
    bv = bn.BinaryView(b"", arch="x86")
    assert adapter._demangled_names(bv, "??0Odd@@QAE@XZ") == (short, full)


def test_demangling_needs_a_platform_or_architecture():
    bv = bn.BinaryView(b"", arch=None)
    assert adapter._demangled_names(bv, "?F@@YAXXZ") == ("?F@@YAXXZ", "?F@@YAXXZ")


# ------------------------------------------------------------------ reverting


def test_revert_restores_placeholders_types_and_comments():
    bv = make_view()
    adapter.resolve_view(bv, options())
    bv.set_comment_at(IAT + 4, "")  # the user cleared one comment meanwhile
    result = adapter.revert(bv)
    assert result.restored == 6 and result.missing == 0 and result.errors == []
    assert names_at(bv, bn.SymbolType.ImportAddressSymbol)[IAT] == "Ordinal_WS2_32_23"
    assert names_at(bv, bn.SymbolType.ExternalSymbol)[EXTERN] == "Ordinal_WS2_32_23"
    assert bv.get_data_var_at(IAT) is None and bv.get_comment_at(IAT) == ""
    for key in (adapter.STATE_KEY, adapter.METADATA_KEY):
        with pytest.raises(KeyError):
            bv.query_metadata(key)
    assert adapter.revert(bv).restored == 0  # nothing left to do


def test_revert_keeps_foreign_changes():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    adapter.resolve_view(bv, options())
    bv.set_comment_at(IAT, "rewritten by the user")
    user = bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "my_socket", namespace="WS2_32", ordinal=23)
    bv.define_user_symbol(user)  # the user renamed it again
    result = adapter.revert(bv)
    # The extern symbol is restored; the IAT one, renamed again by the user, is left alone and reported.
    assert result.restored == 1 and result.changed == 1 and result.missing == 0
    assert result.changed_items == ["socket at 0x403000 (ImportAddressSymbol) is now called my_socket"]
    assert bv.get_symbol_at(IAT, "WS2_32").raw_name == "my_socket"
    assert bv.get_comment_at(IAT) == "rewritten by the user"


def test_revert_reports_errors(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    adapter.resolve_view(bv, options())

    def broken(sym):
        raise RuntimeError("locked")

    monkeypatch.setattr(bv, "undefine_user_symbol", broken)
    result = adapter.revert(bv)
    assert result.restored == 0 and len(result.errors) == 2


@pytest.mark.parametrize("stored", [
    "not json", "{}", json.dumps([{"address": "1"}]), json.dumps([5]), 42,
    json.dumps([{"address": 1, "new": "x", "old": "y", "kind": "NoSuchKind"}]),
])
def test_revert_tolerates_damaged_records(stored):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    bv.store_metadata(adapter.METADATA_KEY, stored)
    result = adapter.revert(bv)
    assert result.restored == 0 and result.errors == []


# ------------------------------------------------------------------ maps from files and DLLs


def write_dll(path, exports, dll_name, **kwargs):
    path.write_bytes(build_pe(exports, dll_name=dll_name, **kwargs).data)
    return str(path)


def test_map_from_dll_uses_file_and_internal_names(tmp_path):
    path = write_dll(tmp_path / "renamed_copy.dll", [named(23, "socket"), Export(24)], "WS2_32.dll")
    result, description = adapter.map_from_dll(path)
    assert dict(result) == {("renamed_copy", 23): "socket", ("ws2_32", 23): "socket"}
    assert "renamed_copy/ws2_32" in description and "x86" in description


def test_load_maps_precedence(tmp_path):
    (tmp_path / "chosen").mkdir()
    chosen = write_dll(tmp_path / "chosen" / "ws2_32.dll", [named(23, "from_chosen_dll")], "ws2_32.dll")
    maps_dir = tmp_path / "maps"
    maps_dir.mkdir()
    save_map_file(maps_dir / "a.json", MapDocument.create([MapTable.create("ws2_32", "any",
                                                                           {23: "from_map", 19: "send_map"})]))
    search = tmp_path / "search"
    search.mkdir()
    write_dll(search / "WS2_32.DLL", [named(19, "from_search"), named(2, "bind_search")], "ws2_32.dll")
    bv = make_view()
    sources = adapter.load_maps(bv, ["ws2_32", "mfc42"], options(map_paths=(str(maps_dir),),
                                                                 dll_search_paths=(str(search),)), chosen)
    maps = sources.maps
    assert maps.lookup("ws2_32", 23) == "from_chosen_dll"
    assert maps.lookup("ws2_32", 19) == "send_map"  # the first map file wins over the second
    assert maps.lookup("ws2_32", 2) == "bind_search"  # only the DLL knows it
    assert maps.lookup("ws2_32", 3) == "closesocket"  # the second map file fills the rest
    assert maps.lookup("mfc42", 1575).startswith("?AfxWinInit")
    assert maps.origin("ws2_32", 23) == chosen and maps.origin("ws2_32", 19) == str(maps_dir / "a.json")
    assert maps.origin("ws2_32", 2).lower() == str(search / "WS2_32.DLL").lower()
    assert maps.origin("ws2_32", 3) == sample_map()
    # One line per source used; the search that found no mfc42 DLL is a note.
    assert len(sources.descriptions) == 4 and sources.errors == []
    assert any(d.startswith("mfc42.dll not found (for x86) in: ") for d in sources.notes)
    # Every lower-precedence source that names an ordinal differently is reported as a conflict.
    conflicts = {(c.ordinal, c.kept, c.other) for c in sources.conflicts}
    assert (23, "from_chosen_dll", "from_map") in conflicts and (23, "from_chosen_dll", "socket") in conflicts
    assert (19, "send_map", "send") in conflicts and (19, "send_map", "from_search") in conflicts


def test_load_maps_collects_errors(tmp_path):
    bad_map = tmp_path / "bad.json"
    bad_map.write_text("{not json")
    bad_dll_dir = tmp_path / "dlls"
    bad_dll_dir.mkdir()
    (bad_dll_dir / "ws2_32.dll").write_bytes(b"MZ not really")
    configured = options(map_paths=(str(bad_map), str(tmp_path / "missing.json"), "  "),
                         dll_search_paths=(str(bad_dll_dir), "", 5))
    sources = adapter.load_maps(make_view(), ["ws2_32"], configured, str(tmp_path / "nope.dll"))
    assert len(sources.errors) == 4
    assert sources.maps.lookup("ws2_32", 23) == "socket"  # the readable map still applies


def test_no_maps_are_bundled():
    sources = adapter.load_maps(make_view(), ["ws2_32", "mfc42", "oleaut32"], adapter.Options(),
                                verify_modules=["ws2_32"])
    assert len(sources.maps) == 0 and sources.maps.candidate_count() == 0
    assert sources.descriptions == [] and sources.errors == [] and sources.verify is None
    package = os.path.dirname(os.path.abspath(adapter.__file__))
    shipped = [name for _dir, _subdirs, files in os.walk(package) for name in files
               if name.endswith((".json", ".json.gz", ".gz", ".lib", ".def", ".ids", ".exports"))]
    assert shipped == []


def test_find_dll(tmp_path):
    (tmp_path / "MiXeD.DLL").write_bytes(b"x")
    (tmp_path / "sub.dll").mkdir()
    assert os.path.basename(adapter.find_dll(str(tmp_path), "mixed")).lower() == "mixed.dll"
    assert adapter.find_dll(str(tmp_path), "sub") is None
    assert adapter.find_dll(str(tmp_path), "absent") is None
    assert adapter.find_dll(str(tmp_path), "") is None
    assert adapter.find_dll(str(tmp_path / "missing"), "mixed") is None


def test_find_dll_handles_listing_errors(tmp_path, monkeypatch):
    def refuse(path):
        raise PermissionError("denied")

    monkeypatch.setattr(adapter.os, "scandir", refuse)
    assert adapter.find_dll(str(tmp_path), "anything") is None


def test_find_dll_listing_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DIRECTORY_ENTRIES", 1)
    for name in ("a.txt", "b.txt", "target.DLL"):
        (tmp_path / name).write_bytes(b"x")
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False)  # force the listing path
    assert adapter.find_dll(str(tmp_path), "target") is None


class _Listing:
    """os.scandir stand-in that yields the real entries in a chosen order."""

    def __init__(self, entries):
        self.entries = entries

    def __enter__(self):
        return iter(self.entries)

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize("reverse", [False, True])
def test_find_dll_listing_does_not_depend_on_directory_order(tmp_path, monkeypatch, reverse):
    for name in ("a.txt", "b.txt", "target.DLL"):
        (tmp_path / name).write_bytes(b"x")
    with os.scandir(str(tmp_path)) as listing:
        entries = sorted(listing, key=lambda entry: entry.name.lower(), reverse=reverse)
    monkeypatch.setattr(adapter.os, "scandir", lambda path: _Listing(entries))
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False)  # force the listing path
    assert os.path.basename(adapter.find_dll(str(tmp_path), "target")) == "target.DLL"
    for cap in (1, 2):
        monkeypatch.setattr(adapter, "MAX_DIRECTORY_ENTRIES", cap)
        assert adapter.find_dll(str(tmp_path), "target") is None
    monkeypatch.setattr(adapter, "MAX_DIRECTORY_ENTRIES", 3)
    assert os.path.basename(adapter.find_dll(str(tmp_path), "target")) == "target.DLL"


@pytest.mark.parametrize("reverse", [False, True])
def test_find_dll_picks_case_variants_deterministically(tmp_path, monkeypatch, reverse):
    names = ("Target.dll", "TARGET.DLL", "target.dll")
    real_scandir = os.scandir
    entries = []
    # Case variants of one name can only coexist on a case-sensitive file
    # system, so model the listing with one real file per variant.
    for index, name in enumerate(names):
        holder = tmp_path / f"variant{index}"
        holder.mkdir()
        (holder / name).write_bytes(b"x")
        with real_scandir(str(holder)) as listing:
            entries.extend(listing)
    entries.sort(key=lambda entry: entry.name, reverse=reverse)
    monkeypatch.setattr(adapter.os, "scandir", lambda path: _Listing(entries))
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False)  # force the listing path
    assert os.path.basename(adapter.find_dll(str(tmp_path), "target")) == "TARGET.DLL"


def test_iter_map_files(tmp_path, monkeypatch):
    for name in ("b.json.gz", "a.json", "notes.txt", "c.JSON"):
        (tmp_path / name).write_bytes(b"{}")
    (tmp_path / "d.json").mkdir()
    listed = list(adapter.iter_map_files([str(tmp_path), "", "  ", 7, str(tmp_path / "x.json")]))
    assert [os.path.basename(p) for p in listed] == ["a.json", "b.json.gz", "c.JSON", "x.json"]
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 1)
    assert [os.path.basename(p) for p in adapter.iter_map_files([str(tmp_path)])] == ["a.json"]


def test_iter_map_files_unlistable_directory(tmp_path, monkeypatch):
    def refuse(path):
        raise PermissionError("denied")

    monkeypatch.setattr(adapter.os, "listdir", refuse)
    assert list(adapter.iter_map_files([str(tmp_path)])) == []


def test_export_map_from_dll(tmp_path):
    dll = write_dll(tmp_path / "Custom.dll", [named(5, "Five"), Export(6), named(7, "Seven")], "Custom.dll",
                    pe32_plus=True)
    out = tmp_path / "custom.json.gz"
    assert adapter.export_map_from_dll(dll, str(out)) == (2, "custom")
    document = load_map_file(out)
    assert [(t.module, t.arch, t.as_dict()) for t in document.tables] == [("custom", "x64", {5: "Five", 7: "Seven"})]
    assert "Custom.dll" in document.source


def test_logging_goes_to_the_named_logger():
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER)


def test_find_dll_scans_the_directory_on_case_sensitive_file_systems(tmp_path, monkeypatch):
    (tmp_path / "MiXeD.DLL").write_bytes(b"x")
    direct = os.path.join(str(tmp_path), "mixed.dll")
    real_isfile = os.path.isfile
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: False if path == direct else real_isfile(path))
    assert os.path.basename(adapter.find_dll(str(tmp_path), "mixed")) == "MiXeD.DLL"


def test_find_dll_takes_the_file_name_of_a_windows_path_on_every_os(tmp_path):
    # os.path.basename keeps backslash paths whole on Linux and macOS; the import's own file name must still match.
    (tmp_path / "Contoso.Widgets").write_bytes(b"x")
    found = adapter.find_dll(str(tmp_path), "contoso.widgets", ["C:\\Windows\\System32\\Contoso.Widgets"])
    assert found is not None and os.path.basename(found).lower() == "contoso.widgets"


@pytest.mark.parametrize("pdb_name", ["C:evil.pdb", "..", "x.pdb:stream", "D:\\elsewhere\\..\\..\\up.pdb"])
def test_pdb_names_from_the_dll_never_leave_its_directory(tmp_path, monkeypatch, pdb_name):
    built = build_pe([named(1, "a"), Export(2)], dll_name="vendor.dll", codeview=(GUID.bytes_le, 1, pdb_name))
    dll = tmp_path / "vendor.dll"
    dll.write_bytes(built.data)
    probed = []
    monkeypatch.setattr(adapter.os.path, "isfile", lambda path: probed.append(path) or False)
    codeview, found = adapter.find_matching_pdb(str(dll))
    assert codeview is not None and codeview.pdb_name == pdb_name and found is None
    directory = os.path.dirname(os.path.abspath(str(dll)))
    assert probed and all(os.path.dirname(os.path.abspath(path)) == directory for path in probed)
    assert not any(":" in os.path.basename(path) or os.path.basename(path) in ("", "..") for path in probed)
    assert os.path.join(directory, "vendor.pdb") in probed  # the <stem>.pdb fallback is still tried


def test_imported_function_placeholders_are_renamed_without_a_type():
    bv = make_view(imports=())
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x401100, "j_Ordinal_WS2_32_23",
                                 namespace="WS2_32", ordinal=23))
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 1 and outcome.applied.typed == 0 and outcome.applied.commented == 0
    assert bv.get_symbol_at(0x401100).raw_name == "j_socket"


class MinimalView:
    """Only the calls collect_import_symbols needs: no namespace helpers, no metadata."""

    def __init__(self, symbols):
        self._symbols = symbols

    def get_symbols_of_type(self, sym_type, start=None, length=None, namespace=None):
        return [s for s in self._symbols if s.type == sym_type]

    def query_metadata(self, key):
        raise RuntimeError("metadata unavailable")


def test_collect_on_a_minimal_view():
    symbol = bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x10, "Ordinal_WS2_32_23", namespace="WS2_32", ordinal=23)
    nameless = bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x14, "")
    (only,) = adapter.collect_import_symbols(MinimalView([symbol, nameless]))
    assert only.info.module_hint == "WS2_32" and only.info.ordinal_hint == 23


def test_jump_thunks_named_after_a_placeholder_are_renamed():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x401200, "j_Ordinal_WS2_32_23"))
    adapter.resolve_view(bv, options())
    thunk = bv.get_symbol_at(0x401200)
    assert thunk.type == bn.SymbolType.FunctionSymbol and thunk.raw_name == "j_socket" and not thunk.auto
    assert adapter.revert(bv).restored == 3 and bv.get_symbol_at(0x401200).raw_name == "j_Ordinal_WS2_32_23"


def test_binding_is_preserved():
    bv = make_view(imports=())
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "Ordinal_WS2_32_23",
                                 binding=bn.SymbolBinding.GlobalBinding, namespace="WS2_32", ordinal=23))
    adapter.resolve_view(bv, options())
    symbol = bv.get_symbol_at(IAT)
    assert symbol.raw_name == "socket" and symbol.binding == bn.SymbolBinding.GlobalBinding
