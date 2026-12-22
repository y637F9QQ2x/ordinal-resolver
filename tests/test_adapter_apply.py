"""Applying and reverting: demangled types, restoring data variables, external locations, tags, verification."""

import json
import struct

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable
from ordinal_resolver.core.planner import REASON_FOLDED
from ordinal_resolver.core.report import COMMENT_PREFIX
from ordinal_resolver.map_files import load_map_file, save_map_file
from pdb_synth import GUID, archive, build_pdb, member, public, short_import
from pe_synth import TEXT_RVA, Export, build_pe, named
from fake_views import BASE, EXTERN, IAT, SOCKET_TYPE, make_view
from pe_synth import Slot, build_importer
from sample_maps import options
from sample_maps import path as sample_map

MFC = "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"


def state_part(bv, part):
    """One part ("renames", "tags", "type_libraries") of the versioned per-view state."""
    state = json.loads(bv.query_metadata(adapter.STATE_KEY))
    assert (state["format"], state["version"]) == (adapter.STATE_FORMAT, adapter.STATE_VERSION)
    return state[part]


def records(bv):
    return state_part(bv, "renames")


def legacy_view(bv, **parts):
    """Turn ``bv`` into a database written by an earlier build: the parts under their own keys, no state key."""
    bv.remove_metadata(adapter.STATE_KEY)
    keys = {"renames": adapter.METADATA_KEY, "tags": adapter.TAGS_KEY, "type_libraries": adapter.LIBRARIES_KEY}
    for part, value in parts.items():
        bv.store_metadata(keys[part], value if isinstance(value, str) else json.dumps(value))
    return bv


# ------------------------------------------------------------------ types for mangled names


def test_mangled_imports_get_their_demangled_type():
    bv = make_view(imports=(("MFC42.DLL", 1575),))
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.typed == 2
    iat, extern = bv.get_data_var_at(IAT), bv.get_data_var_at(EXTERN)
    assert isinstance(iat.type, bn.PointerType) and str(iat.type.target) == "void __thiscall(void)"
    assert str(extern.type) == "void __thiscall(void)" and not extern.auto_discovered
    (first, _second) = sorted(records(bv), key=lambda r: r["address"])
    assert first["type"]["from"] == "demangled name"


def test_demangled_types_can_be_turned_off():
    bv = make_view(imports=(("MFC42.DLL", 1575),))
    assert adapter.resolve_view(bv, options(demangled_types=False)).applied.typed == 0


def test_prefixed_mangled_names_are_demangled_without_the_prefix():
    bv = make_view(imports=(("MFC42.DLL", 1575),))
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x401200, "j_Ordinal_MFC42_1575"))
    adapter.resolve_view(bv, options())
    thunk = bv.get_symbol_at(0x401200)
    assert thunk.raw_name == "j_" + MFC and thunk.short_name == "j_AfxWinInit" and thunk.full_name == "j_AfxWinInit()"


def test_prefixed_names_that_do_not_demangle_stay_raw(monkeypatch):
    from binaryninja import demangle

    monkeypatch.setattr(demangle, "demangle_ms", lambda target, name, options=False: (None, name))
    bv = make_view(imports=())
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x401200, "j_Ordinal_MFC42_1575"))
    adapter.resolve_view(bv, options())
    thunk = bv.get_symbol_at(0x401200)
    assert thunk.short_name == thunk.raw_name == "j_" + MFC


# ------------------------------------------------------------------ type libraries


def test_type_library_from_an_api_returning_a_pair(monkeypatch):
    library = bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})
    bv = make_view(imports=(("WS2_32.dll", 23),), type_libraries=[])
    monkeypatch.setattr(bv, "import_library_object", lambda name, lib=None: (library, SOCKET_TYPE))
    assert adapter.resolve_view(bv, options()).applied.typed == 2
    assert bv.lookup_imported_object_library(IAT) == (library, "socket")
    monkeypatch.setattr(bv, "import_library_object", lambda name, lib=None: (library, None))
    assert adapter._import_object(bv, "socket", None) == (None, None)
    monkeypatch.setattr(bv, "import_library_object", lambda name, lib=None: (SOCKET_TYPE,))
    assert adapter._import_object(bv, "socket", None) == (SOCKET_TYPE, None)


def test_platform_type_library_is_attached_when_it_defines_the_name():
    library = bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})
    unrelated = bn.TypeLibrary("ws2_32", {"other": SOCKET_TYPE})
    bv = make_view(imports=(("WS2_32.dll", 23),), type_libraries=[])
    bv.platform.type_libraries = [library, unrelated]
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.typed == 2 and bv.type_libraries == [library]
    assert bv.lookup_imported_object_library(IAT)[0] is library
    assert records(bv)[0]["type"]["from"] == "type library ws2_32.dll"


def test_attached_platform_libraries_are_recorded_and_reported_by_revert():
    library = bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})
    bv = make_view(imports=(("WS2_32.dll", 23), ("WS2_32.dll", 19)), type_libraries=[])
    bv.platform.type_libraries = [library]
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.attached_libraries == ["ws2_32.dll"]  # once, although it typed two imports
    assert state_part(bv, "type_libraries") == ["ws2_32.dll"]
    result = adapter.revert(bv)
    # Binary Ninja 6.0 has no call to detach a type library: Revert says so instead of claiming a full undo.
    assert result.libraries_kept == ["ws2_32.dll"] and bv.type_libraries == [library]
    for key in (adapter.STATE_KEY, adapter.LIBRARIES_KEY):
        with pytest.raises(KeyError):
            bv.query_metadata(key)
    assert adapter.revert(bv).libraries_kept == []


def test_attached_libraries_accumulate_and_only_attached_ones_are_reported():
    bv = make_view(imports=(("WS2_32.dll", 23),), type_libraries=[])
    bv.platform.type_libraries = [bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})]
    legacy_view(bv, type_libraries=["mfc42.dll", 7, ""])  # recorded by an earlier build
    adapter.resolve_view(bv, options())
    assert state_part(bv, "type_libraries") == ["mfc42.dll", "ws2_32.dll"]
    assert adapter.revert(bv).libraries_kept == ["ws2_32.dll"]  # mfc42.dll is no longer attached
    already = make_view(imports=(("WS2_32.dll", 23),))  # its library was attached by the loader: not ours
    assert adapter.resolve_view(already, options()).applied.attached_libraries == []
    assert state_part(already, "type_libraries") == []
    with pytest.raises(KeyError):
        already.query_metadata(adapter.LIBRARIES_KEY)


def test_libraries_alone_are_still_reported_by_revert():
    bv = make_view()
    legacy_view(bv, type_libraries=["ws2_32.dll"])
    assert adapter.revert(bv).libraries_kept == ["ws2_32.dll"]
    adapter._store_state(bv, type_libraries=["ws2_32.dll"])
    assert adapter.revert(bv).libraries_kept == ["ws2_32.dll"]

    class Closed:
        @property
        def type_libraries(self):
            raise RuntimeError("closed")

    assert adapter._still_attached(Closed(), ["a.dll"]) == ["a.dll"]


def test_platform_libraries_that_fail_are_skipped(monkeypatch):
    library = bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})
    bv = make_view(imports=(("WS2_32.dll", 23),), type_libraries=[])
    bv.platform.type_libraries = [library]

    def refuse(lib):
        raise RuntimeError("library locked")

    monkeypatch.setattr(bv, "add_type_library", refuse)
    assert adapter.resolve_view(bv, options()).applied.typed == 0
    assert any("could not attach type library ws2_32.dll: library locked" in t for _l, t, _g in bn.LOG)

    def broken_lookup(name):
        raise RuntimeError("corrupt library")

    monkeypatch.setattr(library, "get_named_object", broken_lookup)
    assert adapter._library_type(bv, "socket", "ws2_32") == (None, None)

    def broken_platform(name):
        raise RuntimeError("platform gone")

    monkeypatch.setattr(bv.platform, "get_type_libraries_by_name", broken_platform)
    assert adapter._platform_libraries(bv, "ws2_32", ()) == []


def test_another_attached_library_can_type_c_names_but_not_mangled_ones():
    other = bn.TypeLibrary("winsock_extra.dll", {"socket": SOCKET_TYPE, MFC: SOCKET_TYPE})
    bv = make_view(type_libraries=[other])
    assert adapter._library_type(bv, "socket", "ws2_32")[1] is other
    assert adapter._library_type(bv, MFC, "mfc42") == (None, None)


def test_unreadable_type_library_list():
    class View:
        @property
        def type_libraries(self):
            raise RuntimeError("closed")

        def import_library_object(self, name, lib=None):
            return None

    assert adapter._library_type(View(), "socket", "ws2_32") == (None, None)


# ------------------------------------------------------------------ restoring data variables


def test_revert_puts_the_loaders_data_variable_back():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    original = bn.Type("void*")
    bv.define_data_var(IAT, original)
    adapter.resolve_view(bv, options())
    assert not bv.get_data_var_at(IAT).auto_discovered
    record = [r for r in records(bv) if r["address"] == IAT][0]
    assert record["type"]["previous"] == "void*"
    result = adapter.revert(bv)
    restored = bv.get_data_var_at(IAT)
    assert restored.type is original and restored.auto_discovered and result.types_restored == 2
    assert bv.get_data_var_at(EXTERN) is None  # there was nothing before


def test_revert_re_creates_types_from_their_text_in_a_new_session():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    bv.define_data_var(IAT, bn.Type("void*"))
    adapter.resolve_view(bv, options())
    adapter._PREVIOUS_TYPES.clear()  # as after reopening the database
    adapter.revert(bv)
    assert str(bv.get_data_var_at(IAT).type) == "void*" and bv.get_data_var_at(IAT).auto_discovered


def test_revert_reports_types_it_cannot_re_create():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    bv.define_data_var(IAT, bn.Type("<unparseable> thing"))
    adapter.resolve_view(bv, options())
    adapter._PREVIOUS_TYPES.clear()
    result = adapter.revert(bv)
    assert any("could not re-create the original type '<unparseable> thing'" in e for e in result.errors)
    assert bv.get_data_var_at(IAT) is None


def test_revert_keeps_types_the_user_changed_afterwards():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    adapter.resolve_view(bv, options())
    bv.define_user_data_var(IAT, bn.Type("my_type*"))
    result = adapter.revert(bv)
    assert str(bv.get_data_var_at(IAT).type) == "my_type*" and result.types_kept == 1 and result.types_restored == 1


def test_revert_handles_types_that_are_already_gone_and_old_records():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    adapter.resolve_view(bv, options())
    bv.undefine_user_data_var(IAT)
    assert adapter.revert(bv).types_restored == 1  # only the extern variable was still there
    legacy = make_view(imports=(("WS2_32.dll", 23),))
    adapter.resolve_view(legacy, options())
    old_style = [{k: v for k, v in r.items() if k not in ("type", "source")} for r in records(legacy)]
    legacy_view(legacy, renames=old_style)  # no type details, under the key of earlier builds
    legacy.define_data_var(EXTERN, bn.Type("int"))  # an auto variable is never removed
    result = adapter.revert(legacy)
    assert result.restored == 2 and result.types_restored == 1 and legacy.get_data_var_at(IAT) is None
    assert legacy.get_data_var_at(EXTERN).auto_discovered


def test_parse_type_string_variants():
    class View:
        file = None

    assert adapter._recall_type(View(), 0, "int") is None  # no parser

    class Parser(View):
        def parse_type_string(self, text):
            return "parsed"

    assert adapter._recall_type(Parser(), 0, "int") == "parsed"


def test_previous_type_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(adapter, "_PREVIOUS_TYPES_LIMIT", 2)
    bv = make_view()
    for address in range(3):
        adapter._remember_type(bv, address, bn.Type(f"t{address}"))
    assert len(adapter._PREVIOUS_TYPES) == 1


# ------------------------------------------------------------------ records


def test_records_are_replaced_not_duplicated():
    bv = make_view()
    adapter.resolve_view(bv, options())
    for symbol in [s for s in list(bv._user_symbols.values())]:
        bv.undefine_user_symbol(symbol)  # an undo that left the metadata behind
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 6 and len(records(bv)) == 6 and outcome.already_renamed == 0
    rerun = adapter.resolve_view(bv, options())
    assert rerun.already_renamed == 6 and rerun.applied.renamed == 0
    assert adapter.count_records(bv) == 6 and adapter.revertible(bv) == (6, 1)


def test_a_rerun_over_a_still_typed_slot_keeps_the_original_type_record():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    bv.define_data_var(IAT, bn.Type("void*"))
    adapter.resolve_view(bv, options())
    bv.undefine_user_symbol(bv.get_symbol_at(IAT, "WS2_32"))  # the name is gone, our type is not
    adapter.resolve_view(bv, options())
    record = [r for r in records(bv) if r["address"] == IAT][0]
    assert record["type"]["previous"] == "void*"
    adapter.revert(bv)
    assert str(bv.get_data_var_at(IAT).type) == "void*"


# ------------------------------------------------------------------ external locations


def with_location(bv, key="symbol"):
    bv.location_key = key
    library = bv.add_external_library("WS2_32.dll")
    extern = bv.get_symbol_at(EXTERN)
    bv.add_external_location(extern, library, "Ordinal_WS2_32_23", None, True)
    return library


def test_external_location_is_created_for_the_renamed_symbol():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    library = with_location(bv)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.relinked == 1
    location = bv.get_external_location(bv.get_symbol_at(EXTERN))
    assert location.target_symbol == "socket" and location.library is library
    record = [r for r in records(bv) if r["kind"] == "ExternalSymbol"][0]
    assert record["location"] == {"mode": "added", "target": "Ordinal_WS2_32_23"}
    result = adapter.revert(bv)
    assert result.links_restored == 1
    placeholder = bv.get_symbol_at(EXTERN)
    assert placeholder.raw_name == "Ordinal_WS2_32_23"
    assert bv.get_external_location(placeholder).target_symbol == "Ordinal_WS2_32_23"
    assert len(bv.get_external_locations()) == 1


def test_external_location_keyed_by_address_is_updated_in_place():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    with_location(bv, key="address")
    adapter.resolve_view(bv, options())
    assert bv.get_external_location(bv.get_symbol_at(EXTERN)).target_symbol == "socket"
    assert [r for r in records(bv) if r["kind"] == "ExternalSymbol"][0]["location"]["mode"] == "updated"
    adapter.revert(bv)
    assert bv.get_external_location(bv.get_symbol_at(EXTERN)).target_symbol == "Ordinal_WS2_32_23"


def test_external_location_with_only_a_target_address():
    bv = make_view(imports=(("WS2_32.dll", 23),))
    library = bv.add_external_library("WS2_32.dll")
    bv.add_external_location(bv.get_symbol_at(EXTERN), library, None, 0x1234, True)
    adapter.resolve_view(bv, options())
    location = bv.get_external_location(bv.get_symbol_at(EXTERN))
    assert location.target_symbol == "socket" and location.target_address == 0x1234
    assert [r for r in records(bv) if r["kind"] == "ExternalSymbol"][0]["location"]["target"] is None


def test_external_location_failures_are_logged(monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    with_location(bv)

    def refuse(*args):
        raise RuntimeError("links are read-only")

    monkeypatch.setattr(bv, "add_external_location", refuse)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.relinked == 0 and outcome.applied.renamed == 2
    assert any("could not update the external location" in t for _l, t, _g in bn.LOG)


def test_external_location_helpers_tolerate_odd_objects():
    class Location:
        @property
        def has_target_symbol(self):
            raise RuntimeError("stale")

    assert adapter._location_target(Location()) is None

    class Numeric:
        has_target_symbol = True
        target_symbol = 5

    assert adapter._location_target(Numeric()) is None
    bv = make_view()
    assert adapter._external_location(bv, None) is None

    def explode(symbol):
        raise RuntimeError("no handle")

    bv.get_external_location = explode
    assert adapter._external_location(bv, object()) is None
    assert adapter._relink(bv, {"kind": "ExternalSymbol", "address": 1, "namespace": ""}, None, "x") is False
    assert adapter._relink(bv, {"kind": "ExternalSymbol", "address": 1, "namespace": ""}, object(), "x") is False


def test_external_locations_name_the_library_of_extern_symbols():
    bv = make_view(imports=(("WS2_32.dll", 23),), extern_mapping=False)
    library = bv.add_external_library("WS2_32.dll")
    bv.add_external_location(bv.get_symbol_at(EXTERN), library, "Ordinal_WS2_32_23", None, True)
    extern = [vs.info for vs in adapter.collect_import_symbols(bv) if vs.info.kind == "ExternalSymbol"]
    assert extern[0].module_hint == "WS2_32.dll"

    class BrokenLocation:
        @property
        def source_symbol(self):
            raise RuntimeError("stale")

    bv.get_external_locations = lambda: [BrokenLocation()]
    assert adapter._external_library_mapping(bv) == {}

    def explode():
        raise RuntimeError("no API")

    bv.get_external_locations = explode
    assert adapter._external_library_mapping(bv) == {}


# ------------------------------------------------------------------ tags


def test_unresolved_imports_are_tagged_and_retagged():
    bv = make_view()
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.tagged == 1
    (tag,) = bv.get_tags_at(IAT + 12)
    assert tag.type.name == adapter.TAG_TYPE and tag.type.icon == adapter.TAG_ICON
    assert tag.data.startswith("ws2_32!#77: the maps know ") and tag.data.endswith("but not #77")
    assert state_part(bv, "tags") == [IAT + 12]
    assert bv.analysis_updates == 1
    adapter.resolve_view(bv, options())  # still unresolved: the tag is replaced, not duplicated
    assert len(bv.get_tags_at(IAT + 12)) == 1


def test_a_rerun_with_nothing_new_leaves_the_view_untouched():
    # Reopening a database with autoResolve on: nothing to rename and the tags are right, so no undo step,
    # no metadata write (the database stays unmodified) and no analysis update.
    bv = make_view(imports=(("WS2_32.dll", 77),))
    first = adapter.resolve_view(bv, options())
    assert first.applied.retagged and first.applied.tagged == 1 and bv.undo_groups == 1
    mutations, analysis = len(bv.mutations), bv.analysis_updates
    again = adapter.resolve_view(bv, options())
    assert again.applied.tagged == 1 and not again.applied.retagged and again.applied.renamed == 0
    assert (len(bv.mutations), bv.undo_groups, bv.analysis_updates) == (mutations, 1, analysis)
    assert len(bv.get_tags_at(IAT)) == 1


def test_renames_keep_tags_that_are_already_right():
    bv = make_view()
    adapter.resolve_view(bv, options())
    for address in (IAT, EXTERN):  # the user removes the names of WS2_32 #23 by hand
        bv.undefine_user_symbol(bv.get_symbol_at(address))
    assert bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"
    tag_writes = [m for m in bv.mutations if m[0] in ("add_tag", "remove_tags", "store_metadata")]
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 2 and outcome.applied.tagged == 1 and not outcome.applied.retagged
    writes = [m for m in bv.mutations if m[0] in ("add_tag", "remove_tags", "store_metadata")]
    assert writes == tag_writes + [("store_metadata", adapter.STATE_KEY)]  # the records only


@pytest.mark.parametrize("change", ["text", "removed", "extra", "unreadable"])
def test_tags_that_changed_are_rewritten(change, monkeypatch):
    bv = make_view(imports=(("WS2_32.dll", 77),))
    adapter.resolve_view(bv, options())
    if change == "text":
        bv.get_tags_at(IAT)[0].data = "edited by hand"
    elif change == "removed":
        bv.remove_user_data_tags_of_type(IAT, adapter.TAG_TYPE)
    elif change == "extra":
        bv.add_tag(IAT, adapter.TAG_TYPE, "a second one", True)
    else:
        def explode(address, auto=None):
            raise RuntimeError("tags unavailable")

        monkeypatch.setattr(bv, "get_tags_at", explode)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.retagged and outcome.applied.tagged == 1
    if change != "unreadable":
        (tag,) = bv.get_tags_at(IAT)
        assert tag.data.startswith("ws2_32!#77")


def test_tags_disappear_once_the_import_is_resolved(tmp_path):
    bv = make_view()
    adapter.resolve_view(bv, options())
    path = tmp_path / "map.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {77: "WSAFromMap"})]))
    outcome = adapter.resolve_view(bv, adapter.Options(map_paths=(str(path),)))
    assert outcome.applied.tagged == 0 and bv.get_tags_at(IAT + 12) == []
    assert state_part(bv, "tags") == [] and adapter._load_tag_addresses(bv) == []
    with pytest.raises(KeyError):
        bv.query_metadata(adapter.TAGS_KEY)


def test_tags_can_be_turned_off_but_stale_ones_still_go():
    bv = make_view()
    adapter.resolve_view(bv, options())
    adapter.resolve_view(bv, options(add_tags=False))
    assert bv.get_tags_at(IAT + 12) == []
    fresh = make_view()
    assert adapter.resolve_view(fresh, options(add_tags=False)).applied.tagged == 0
    assert fresh.get_tags_at(IAT + 12) == []


def test_revert_removes_tags():
    bv = make_view()
    adapter.resolve_view(bv, options())
    result = adapter.revert(bv)
    assert result.tags_removed == 1 and bv.get_tags_at(IAT + 12) == []
    for key in (adapter.STATE_KEY, adapter.TAGS_KEY):
        with pytest.raises(KeyError):
            bv.query_metadata(key)


def test_tag_failures_are_reported(monkeypatch):
    bv = make_view()

    def refuse(*args):
        raise RuntimeError("tags locked")

    monkeypatch.setattr(bv, "add_tag", refuse)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.tagged == 0 and any("tags locked" in e for e in outcome.applied.errors)
    adapter._store_state(bv, tags=[IAT, True, -1, "x"])
    assert adapter._load_tag_addresses(bv) == [IAT]
    legacy_view(bv, tags=[IAT, True, -1, "x"])
    assert adapter._load_tag_addresses(bv) == [IAT]
    monkeypatch.setattr(bv, "remove_user_data_tags_of_type", refuse)
    errors = []
    assert adapter._remove_tags(bv, [IAT], errors) == 0 and errors == ["tag at 0x403000: tags locked"]


def test_tag_type_creation_failures_and_missing_api(monkeypatch):
    bv = make_view()

    def refuse(name, icon):
        raise RuntimeError("no tag types")

    monkeypatch.setattr(bv, "create_tag_type", refuse)
    assert adapter._ensure_tag_type(bv) is False
    assert any("could not create the tag type" in t for _l, t, _g in bn.LOG)
    monkeypatch.setattr(bv, "get_tag_type", None)
    assert adapter._ensure_tag_type(bv) is False
    monkeypatch.setattr(bv, "remove_user_data_tags_of_type", None)
    assert adapter._remove_tags(bv, [IAT], []) == 0
    bv.create_tag_type  # noqa: B018 - the existing type is reused below
    other = make_view()
    other.create_tag_type(adapter.TAG_TYPE, "x")
    adapter.resolve_view(other, options())
    assert other.get_tag_type(adapter.TAG_TYPE).icon == "x"


def test_imports_without_an_address_are_not_tagged():
    bv = make_view(imports=())
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ExternalSymbol, 0, "Ordinal_WS2_32_77", ordinal=77))
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.tagged == 0 and len(outcome.plan.unresolved) == 1


# ------------------------------------------------------------------ verifying names Binary Ninja assigned


def by_ordinal_view(name, ordinal, size=4, *, slot=None, namespace="WS2_32", symbol_ordinal=None, **importer):
    """An import of WS2_32 by ``ordinal`` that Binary Ninja named ``name``, laid out as the PE loader does:
    the file's import table says "by ordinal", while the view reads the relocated extern address."""
    bv = make_view(imports=(), arch="x86" if size == 4 else "x86_64",
                   slots=[slot or Slot("WS2_32.dll", IAT - BASE, ordinal)], importer=importer)
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, name, namespace=namespace,
                                 ordinal=ordinal if symbol_ordinal is None else symbol_ordinal))
    return bv


def test_names_from_another_dll_build_are_listed():
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115)
    outcome = adapter.resolve_view(bv, options())
    (mismatch,) = outcome.plan.mismatches
    assert (mismatch.name, mismatch.expected, mismatch.origin) == ("WSAStartupFromOtherBuild", "WSAStartup",
                                                                   sample_map())
    assert bv.get_symbol_at(IAT).raw_name == "WSAStartupFromOtherBuild"


def test_names_are_checked_only_against_the_configured_maps(tmp_path):
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115)
    outcome = adapter.resolve_view(bv, adapter.Options(rename_mismatched=True))
    assert outcome.plan.mismatches == () and outcome.sources.verify is None  # nothing configured: nothing to check
    assert bv.get_symbol_at(IAT).raw_name == "WSAStartupFromOtherBuild"
    lib = tmp_path / "ws2_32.lib"
    lib.write_bytes(archive(member(b"w/", short_import(0x14C, "_WSAStartup@8", "WS2_32.dll", 115, 0))))
    (mismatch,) = adapter.resolve_view(bv, adapter.Options(map_paths=(str(lib),))).plan.mismatches
    assert (mismatch.expected, mismatch.origin) == ("WSAStartup", str(lib))
    # The first configured source wins, as it does for placeholders.
    first = adapter.resolve_view(bv, options(map_paths=(str(lib),))).plan.mismatches[0]
    assert first.origin == str(lib)


def test_mismatched_names_can_be_renamed_and_reverted():
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115, size=8)
    outcome = adapter.resolve_view(bv, options(rename_mismatched=True))
    assert outcome.applied.renamed == 1 and bv.get_symbol_at(IAT).raw_name == "WSAStartup"
    again = adapter.resolve_view(bv, options(rename_mismatched=True))
    assert again.plan.mismatches == () and again.plan.actions == ()
    adapter.revert(bv)
    assert bv.get_symbol_at(IAT).raw_name == "WSAStartupFromOtherBuild"


def test_names_renamed_by_ordinal_resolver_are_not_second_guessed(tmp_path):
    path = tmp_path / "map.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {115: "VendorStartup"})]))
    bv = by_ordinal_view("Ordinal_WS2_32_115", 115)
    adapter.resolve_view(bv, adapter.Options(map_paths=(str(path),)))
    assert bv.get_symbol_at(IAT).raw_name == "VendorStartup"
    outcome = adapter.resolve_view(bv, options(rename_mismatched=True))
    assert outcome.plan.mismatches == () and bv.get_symbol_at(IAT).raw_name == "VendorStartup"


def test_the_relocated_iat_does_not_hide_imports_by_ordinal():
    # As in Binary Ninja (MRINFO.EXE: WS2_32 #23 at 0x140004158 reads 0x14000a060): the slot reads the extern
    # address, so the view's bytes cannot say "by ordinal"; the file's import table does.
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115, size=8)
    assert int.from_bytes(bv.read(IAT, 8), "little") == EXTERN
    assert adapter._imports_by_ordinal(bv, IAT, 115) is False
    (info,) = [vs.info for vs in adapter.collect_import_symbols(bv) if vs.info.address == IAT]
    assert info.by_ordinal and (info.module_hint, info.ordinal_hint) == ("WS2_32", 115)


def test_bound_and_delay_loaded_imports_by_ordinal_are_verified():
    bound = by_ordinal_view("WSAStartupFromOtherBuild", 115, size=8, bound_iat=True)
    assert [m.expected for m in adapter.resolve_view(bound, options()).plan.mismatches] == ["WSAStartup"]
    delayed = by_ordinal_view("WSAStartupFromOtherBuild", 115, slot=Slot("WS2_32.dll", IAT - BASE, 115, delayed=True))
    assert [m.expected for m in adapter.resolve_view(delayed, options()).plan.mismatches] == ["WSAStartup"]


@pytest.mark.parametrize("slot,namespace,symbol_ordinal", [
    (Slot("WS2_32.dll", IAT - BASE, None, "WSAStartup", 115), "WS2_32", 115),  # by name; 115 is only the hint
    (Slot("WS2_32.dll", IAT - BASE, 116), "WS2_32", 115),  # the loader recorded another ordinal
    (Slot("WSOCK32.dll", IAT - BASE, 115), "WS2_32", 115),  # the slot belongs to another module
    (Slot("WS2_32.dll", IAT - BASE + 0x40, 115), "WS2_32", 115),  # the table knows no such slot
])
def test_imports_the_table_does_not_confirm_are_not_verified(slot, namespace, symbol_ordinal):
    bv = by_ordinal_view("SomethingElse", 115, slot=slot, namespace=namespace, symbol_ordinal=symbol_ordinal)
    outcome = adapter.resolve_view(bv, options(rename_mismatched=True))
    assert outcome.plan.mismatches == () and bv.get_symbol_at(IAT).raw_name == "SomethingElse"


def test_the_import_table_completes_symbols_without_module_or_ordinal():
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115, namespace=None, symbol_ordinal=0)
    (mismatch,) = adapter.resolve_view(bv, options()).plan.mismatches
    assert (mismatch.module, mismatch.ordinal, mismatch.expected) == ("ws2_32", 115, "WSAStartup")


def test_the_extern_symbol_of_a_confirmed_import_is_verified_too():
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115)
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ExternalSymbol, EXTERN, "WSAStartupFromOtherBuild",
                                 namespace=bv.external_namespace(), ordinal=115))
    bv.store_metadata("SymbolExternalLibraryMapping", {"WSAStartupFromOtherBuild": "WS2_32.dll"})
    outcome = adapter.resolve_view(bv, options(rename_mismatched=True))
    assert sorted(m.kind for m in outcome.plan.mismatches) == ["ExternalSymbol", "ImportAddressSymbol"]
    assert bv.get_symbol_at(IAT).raw_name == bv.get_symbol_at(EXTERN).raw_name == "WSAStartup"


def test_a_rebased_view_maps_the_import_table_at_its_own_base():
    raw = build_importer([Slot("WS2_32.dll", 0x3000, 115)], image_base=BASE).data
    bv = bn.BinaryView(b"\0" * 0x8000, start=0x10000000, raw=raw)
    bv.add_relocation(0x10003000, 4, 0x10005000)
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x10003000, "WSAStartupFromOtherBuild",
                                 namespace="WS2_32", ordinal=115))
    assert adapter.import_slots(bv)[0x10003000].ordinal == 115
    assert len(adapter.resolve_view(bv, options()).plan.mismatches) == 1


def test_the_raw_parent_is_measured_by_its_length_property():
    # Binary Ninja's BinaryView has a length property and no __len__: len() of the Raw parent raised TypeError,
    # so the import tables were never read and names were never checked on a real view.
    assert not hasattr(bn.BinaryView, "__len__")
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115)
    with pytest.raises(TypeError):
        len(bv.parent_view)
    assert adapter.import_slots(bv)[IAT].ordinal == 115
    assert [m.expected for m in adapter.resolve_view(bv, options()).plan.mismatches] == ["WSAStartup"]


class RawFile:
    """A Raw parent view reduced to ``start``, ``read`` and the given ``length``/``end`` (and no ``__len__``)."""

    def __init__(self, raw, **bounds):
        self._raw = raw
        self.start = raw.start
        self.__dict__.update(bounds)

    def read(self, address, length):
        return self._raw.read(address, length)


def test_the_raw_parent_length_falls_back_to_its_end(monkeypatch):
    bv = by_ordinal_view("WSAStartupFromOtherBuild", 115)
    raw = bv.parent_view
    for bounds in ({"length": raw.length}, {"end": raw.end}, {"length": None, "end": raw.end},
                   {"length": True, "end": raw.end}, {"length": "0x2000", "end": raw.end}):
        monkeypatch.setattr(bv, "_parent", RawFile(raw, **bounds))
        assert adapter.import_slots(bv)[IAT].ordinal == 115, bounds
    bn.LOG.clear()
    for bounds in ({}, {"length": None}, {"end": None}, {"end": True}, {"length": None, "end": "end"},
                   {"start": None, "length": raw.length}, {"start": True, "end": raw.end}):
        monkeypatch.setattr(bv, "_parent", RawFile(raw, **bounds))
        assert adapter.import_slots(bv) is None, bounds
    assert any("import tables not read" in t for _l, t, _g in bn.LOG)


def test_views_without_a_usable_file_fall_back_to_the_view_bytes(monkeypatch):
    bare = bn.BinaryView(b"\0" * 0x8000, start=BASE)  # no Raw parent
    bare.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "WSAStartupFromOtherBuild",
                                   namespace="WS2_32", ordinal=115))
    assert adapter.import_slots(bare) is None
    bare.write(IAT, (0x80000000 | 115).to_bytes(4, "little"))  # an unrelocated thunk can be trusted
    assert len(adapter.resolve_view(bare, options()).plan.mismatches) == 1
    bare.add_relocation(IAT, 4, EXTERN)  # a relocated one cannot
    assert adapter.resolve_view(bare, options()).plan.mismatches == ()

    junk = bn.BinaryView(b"\0" * 0x8000, start=BASE, raw=b"not a PE file")
    assert adapter.import_slots(junk) is None and any("import tables not read" in t for _l, t, _g in bn.LOG)
    empty = bn.BinaryView(b"\0" * 0x8000, start=BASE, raw=b"")
    assert adapter.import_slots(empty) is None
    view = by_ordinal_view("x", 115)
    monkeypatch.setattr(adapter, "MAX_IMAGE_BYTES", 16)
    assert adapter.import_slots(view) is None


def test_unreadable_parent_views_fall_back(monkeypatch):
    view = by_ordinal_view("x", 115)
    parent = view.parent_view

    def explode(address, length):
        raise RuntimeError("raw view closed")

    monkeypatch.setattr(parent, "read", explode)
    assert adapter.import_slots(view) is None
    monkeypatch.setattr(parent, "read", lambda address, length: b"MZ")  # short read
    assert adapter.import_slots(view) is None

    class NoParent:
        @property
        def parent_view(self):
            raise AttributeError("raw views have none")

    assert adapter.import_slots(NoParent()) is None


def test_damaged_import_descriptors_are_logged_and_reported():
    from pe_synth import rva_to_file_offset

    built = build_importer([Slot("WS2_32.dll", IAT - BASE, 115), Slot("BROKEN.dll", IAT - BASE + 8, 7)],
                           image_base=BASE)
    raw = bytearray(built.data)
    # Descriptor 1's DLL name points far outside the image: that descriptor's slots cannot be read.
    struct.pack_into("<I", raw, rva_to_file_offset(built.offsets["import_descriptors"]) + 20 + 12, 0x7FFF0000)
    bv = bn.BinaryView(b"\0" * 0x8000, start=BASE, raw=bytes(raw))
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "WSAStartupFromOtherBuild",
                                 namespace="WS2_32", ordinal=115))
    bn.LOG.clear()
    warnings = []
    slots = adapter.import_slots(bv, warnings)
    assert slots[IAT].ordinal == 115 and IAT + 8 not in slots
    assert len(warnings) == 1 and "import descriptor 1" in warnings[0]
    assert ("warn", warnings[0], adapter.LOGGER) in bn.LOG
    assert adapter.import_slots(bv)[IAT].ordinal == 115  # the list is optional; the warning is still logged
    outcome = adapter.resolve_view(bv, options(), dry_run=True)
    assert outcome.sources.errors[0] == warnings[0]
    assert len(outcome.plan.mismatches) == 1  # the readable descriptor is still checked
    clean = []
    adapter.import_slots(by_ordinal_view("x", 115), clean)
    assert clean == []


def test_image_base_falls_back_to_start_and_the_file():
    class Rebased:
        @property
        def image_base(self):
            raise RuntimeError("no image base")

        start = 0x500000

    assert adapter._image_base(Rebased(), 0x400000) == 0x500000

    class Nothing:
        image_base = True
        start = None

    assert adapter._image_base(Nothing(), 0x400000) == 0x400000


def test_relocation_queries_are_optional(monkeypatch):
    bv = make_view(imports=())
    bv.write(IAT, (0x80000000 | 115).to_bytes(4, "little"))

    def missing(address, size):
        raise AttributeError("old API")

    monkeypatch.setattr(bv, "range_contains_relocation", missing)
    assert adapter._imports_by_ordinal(bv, IAT, 115) is True


@pytest.mark.parametrize("value,size,ordinal,expected", [
    (0x80000073, 4, 115, True),
    (0x00000073, 4, 115, False),  # an RVA of a hint/name entry: imported by name
    (0x80010073, 4, 115, False),  # reserved bits set
    (0x80000074, 4, 115, False),  # another ordinal
    ((1 << 63) | 115, 8, 115, True),
    (0x80000073, 4, 0, False),
])
def test_import_by_ordinal_detection(value, size, ordinal, expected):
    bv = make_view(imports=(), arch="x86" if size == 4 else "x86_64")
    bv.write(IAT, value.to_bytes(size, "little"))
    assert adapter._imports_by_ordinal(bv, IAT, ordinal) is expected


def test_import_by_ordinal_detection_survives_odd_views():
    bv = make_view(imports=())
    assert adapter._imports_by_ordinal(bv, bv.end - 2, 1) is False  # short read

    def explode(address, length):
        raise RuntimeError("unmapped")

    bv.read = explode
    assert adapter._imports_by_ordinal(bv, IAT, 1) is False
    nothing = make_view(imports=(), arch=None)
    assert adapter._address_size(nothing) == 0 and adapter._imports_by_ordinal(nothing, IAT, 1) is False


# ------------------------------------------------------------------ folded code


def folded_map(tmp_path):
    path = tmp_path / "mfc.json"
    save_map_file(path, MapDocument.create([MapTable.create("mfc42", "x86", {},
                                                            candidates={300: ["?A@@YAXXZ", "?B@@YAXXZ"]})]))
    return str(path)


def test_folded_ordinals_are_reported_and_tagged(tmp_path):
    bv = make_view(imports=(("MFC42.DLL", 300),))
    outcome = adapter.resolve_view(bv, adapter.Options(map_paths=(folded_map(tmp_path),)))
    assert [u.reason for u in outcome.plan.unresolved] == [REASON_FOLDED, REASON_FOLDED]
    assert bv.get_tags_at(IAT)[0].data == "mfc42!#300: the code is shared by ?A@@YAXXZ, ?B@@YAXXZ"


def test_folded_ordinals_can_take_the_first_candidate(tmp_path):
    bv = make_view(imports=(("MFC42.DLL", 300),))
    adapter.resolve_view(bv, adapter.Options(map_paths=(folded_map(tmp_path),), folded="first"))
    assert bv.get_symbol_at(IAT).raw_name == "?A@@YAXXZ"
    assert bv.get_comment_at(IAT).endswith("; identical code folding; the same code is also ?B@@YAXXZ")
    assert bv.get_comment_at(IAT).startswith(COMMENT_PREFIX)


# ------------------------------------------------------------------ the busy guard


def test_busy_guard():
    bv = make_view()
    assert adapter.is_busy(bv) is None and adapter.begin_work(bv, "resolving")
    assert not adapter.begin_work(bv, "reverting") and adapter.is_busy(bv) == "resolving"
    adapter.end_work(bv)
    adapter.end_work(bv)  # harmless twice
    assert adapter.is_busy(bv) is None


def test_view_keys():
    bv = make_view()
    assert adapter._view_key(bv) == ("session", bv.file.session_id)

    class FileOnly:
        session_id = None
        filename = "C:/x.bndb"

    class ViewWithFile:
        file = FileOnly()

    assert adapter._view_key(ViewWithFile()) == ("file", "C:/x.bndb")
    bare = object()
    assert adapter._view_key(bare) == ("object", id(bare))


# ------------------------------------------------------------------ exporting with a PDB, import libraries, .def


def vendor(tmp_path, age=1):
    built = build_pe([named(1, "Named"), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20),
                      Export(4, forwarder="OTHER.Thing")],
                     dll_name="vendor.dll", codeview=(GUID.bytes_le, age, "vendor.pdb"))
    dll = tmp_path / "vendor.dll"
    dll.write_bytes(built.data)
    pdb = build_pdb([public("_Two@0", 1, 0x10), public("_ThreeA", 1, 0x20), public("_ThreeB", 1, 0x20)],
                    sections=(TEXT_RVA, built.rvas["edata"]))
    return str(dll), pdb


def test_export_with_a_pdb(tmp_path):
    dll, pdb = vendor(tmp_path)
    (tmp_path / "symbols.pdb").write_bytes(pdb)
    summary = adapter.export_map(dll, str(tmp_path / "out.json"), pdb_path=str(tmp_path / "symbols.pdb"))
    assert (summary.entries, summary.candidates, summary.unnamed, summary.modules) == (3, 1, 0, ("vendor",))
    table = load_map_file(tmp_path / "out.json").tables[0]
    assert table.as_dict() == {1: "Named", 2: "Two", 4: "Thing"} and "symbols.pdb" in table.source


def test_export_rejects_a_pdb_of_another_build(tmp_path):
    dll, _pdb = vendor(tmp_path, age=2)
    (tmp_path / "vendor.pdb").write_bytes(build_pdb([public("x", 1, 0)]))
    with pytest.raises(ParseError, match=r"vendor.pdb does not belong to vendor.dll \(GUID/age"):
        adapter.export_map(dll, str(tmp_path / "out.json"), pdb_path=str(tmp_path / "vendor.pdb"))
    plain = tmp_path / "plain.dll"
    plain.write_bytes(build_pe([named(1, "x")]).data)
    with pytest.raises(ParseError, match="has no CodeView record"):
        adapter.export_map(str(plain), str(tmp_path / "out.json"), pdb_path=str(tmp_path / "vendor.pdb"))


def test_find_matching_pdb(tmp_path):
    dll, pdb = vendor(tmp_path)
    assert adapter.find_matching_pdb(dll)[1] is None
    (tmp_path / "vendor.pdb").write_bytes(b"not a pdb")
    assert adapter.find_matching_pdb(dll)[1] is None
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    codeview, found = adapter.find_matching_pdb(dll)
    assert codeview.pdb_basename == "vendor.pdb" and found == str(tmp_path / "vendor.pdb")
    plain = tmp_path / "plain.dll"
    plain.write_bytes(build_pe([named(1, "x")]).data)
    assert adapter.find_matching_pdb(str(plain)) == (None, None)
    assert adapter.find_matching_pdb(str(tmp_path / "missing.dll")) == (None, None)


def _no_publics(*args, **kwargs):
    raise AssertionError("the public symbols of a PDB were parsed")


def test_finding_the_pdb_reads_only_its_headers(tmp_path, monkeypatch):
    # Looking for the PDB next to a DLL runs without a prompt: it must not parse every public symbol.
    dll, pdb = vendor(tmp_path)
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    monkeypatch.setattr(adapter, "read_pdb", _no_publics)
    codeview, found = adapter.find_matching_pdb(dll)
    assert codeview.pdb_basename == "vendor.pdb" and found == str(tmp_path / "vendor.pdb")
    assert adapter.dll_pdb_status(dll) == (2, codeview, found)


def test_export_checks_the_pdb_identity_before_its_publics(tmp_path, monkeypatch):
    dll, _pdb = vendor(tmp_path, age=2)
    (tmp_path / "vendor.pdb").write_bytes(build_pdb([public("x", 1, 0)]))
    monkeypatch.setattr(adapter, "read_pdb", _no_publics)
    with pytest.raises(ParseError, match=r"vendor.pdb does not belong to vendor.dll \(GUID/age"):
        adapter.export_map(dll, str(tmp_path / "out.json"), pdb_path=str(tmp_path / "vendor.pdb"))


def test_exporting_with_a_pdb_can_be_stopped(tmp_path):
    dll, pdb = vendor(tmp_path)
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    out = tmp_path / "out.json"
    with pytest.raises(ParseError, match="cancelled"):
        adapter.export_map(dll, str(out), pdb_path=str(tmp_path / "vendor.pdb"), should_stop=lambda: True)
    assert not out.exists()
    summary = adapter.export_map(dll, str(out), pdb_path=str(tmp_path / "vendor.pdb"), should_stop=lambda: False)
    assert summary.entries == 3 and out.is_file()


def test_dll_pdb_status(tmp_path):
    dll, pdb = vendor(tmp_path)
    unnamed, codeview, found = adapter.dll_pdb_status(dll)
    assert unnamed == 2 and codeview is not None and found is None
    named_only = tmp_path / "named.dll"
    named_only.write_bytes(build_pe([named(1, "x")]).data)
    assert adapter.dll_pdb_status(str(named_only)) == (0, None, None)
    library = tmp_path / "x.lib"
    library.write_bytes(b"!<arch>\n")
    assert adapter.dll_pdb_status(str(library)) == (0, None, None)
    assert adapter.dll_pdb_status(str(tmp_path / "missing.dll")) == (0, None, None)


def test_export_import_libraries_def_files_and_others(tmp_path):
    deffile = tmp_path / "widgets.def"
    deffile.write_bytes(b"EXPORTS\n WidgetCreate @1\n")
    summary = adapter.export_map(str(deffile), str(tmp_path / "widgets.json"))
    assert (summary.modules, summary.arches, summary.entries) == (("widgets",), ("any",), 1)
    assert "widgets.def" in load_map_file(tmp_path / "widgets.json").source
    other = tmp_path / "notes.txt"
    other.write_bytes(b"hello")
    with pytest.raises(ParseError, match="neither a PE image, an import library nor a module-definition file"):
        adapter.export_map(str(other), str(tmp_path / "x.json"))


def test_export_reports_damaged_export_tables(tmp_path):
    built = build_pe([named(1, "Alpha"), named(2, "Beta")], dll_name="vendor.dll")
    dll = tmp_path / "vendor.dll"
    dll.write_bytes(built.patched("name_pointers", "<I", 0x7FFF0000))  # name #0 ("Alpha") cannot be read
    bn.LOG.clear()
    summary = adapter.export_map(str(dll), str(tmp_path / "out.json"))
    assert summary.entries == 1 and len(summary.warnings) == 1
    assert summary.warnings[0].startswith("vendor.dll: name #0 unreadable")
    assert ("warn", summary.warnings[0], adapter.LOGGER) in bn.LOG
    intact = tmp_path / "intact.dll"
    intact.write_bytes(built.data)
    assert adapter.export_map(str(intact), str(tmp_path / "intact.json")).warnings == ()


def test_export_reports_a_truncated_pdb_and_capped_candidates(tmp_path, monkeypatch):
    from ordinal_resolver.core import pdb as pdb_module

    dll, _pdb = vendor(tmp_path)
    folded = [public(f"_F{i}", 1, 0x20) for i in range(3)]  # ordinal 3's code
    malformed = struct.pack("<HH", 1, 0x110E)  # shorter than its own kind field: the read stops here
    pdb = build_pdb([public("_Two@0", 1, 0x10)] + folded + [malformed, public("_Lost", 1, 0x30)],
                    sections=(TEXT_RVA, 0x2000))
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    monkeypatch.setattr(pdb_module, "MAX_CANDIDATES", 2)  # so three folded names exceed the cap
    bn.LOG.clear()
    summary = adapter.export_map(dll, str(tmp_path / "out.json"), pdb_path=str(tmp_path / "vendor.pdb"))
    assert summary.entries == 3 and summary.unnamed == 1  # ordinal 3: too many folded names
    truncated, capped = summary.warnings
    assert "malformed symbol record at offset" in truncated and "at least 4 public symbol(s)" in truncated
    assert "ordinal 3 has at least 3 folded public symbols" in capped and "not recorded" in capped
    assert all(("warn", text, adapter.LOGGER) in bn.LOG for text in summary.warnings)


def test_export_reports_skipped_import_library_objects(tmp_path):
    library = tmp_path / "vendor.lib"
    library.write_bytes(archive(member(b"v/", short_import(0x14C, "_VendorInit@0", "VENDOR.dll", 1, 0)),
                                member(b"o/", short_import(0x1234, "f", "ODD.dll", 2, 0))))
    summary = adapter.export_map(str(library), str(tmp_path / "vendor.json"))
    assert summary.entries == 1
    assert summary.warnings == ("vendor.lib: 1 import-by-ordinal object(s) skipped (unknown machine)",)


def test_unnamed_exports_count():
    directory = __import__("ordinal_resolver.core.pe_exports", fromlist=["x"]).parse_export_directory(
        build_pe([named(1, "a"), Export(2), Export(3, forwarder="X.Y"), Export(4, forwarder="X.#1")]).data)
    assert adapter.unnamed_exports(directory) == 1
    assert struct.calcsize("<I") == 4


# ------------------------------------------------------------------ the versioned per-view state


def logged(text):
    return any(text in message for _level, message, _logger in bn.LOG)


def test_state_round_trip_uses_one_versioned_key():
    bv = make_view()
    adapter.resolve_view(bv, options())
    assert len(records(bv)) == 6 and state_part(bv, "tags") == [IAT + 12]
    for key in (adapter.METADATA_KEY, adapter.TAGS_KEY, adapter.LIBRARIES_KEY):
        with pytest.raises(KeyError):
            bv.query_metadata(key)
    assert adapter.revertible(bv) == (6, 1)
    result = adapter.revert(bv)
    assert result.restored == 6 and result.tags_removed == 1
    with pytest.raises(KeyError):
        bv.query_metadata(adapter.STATE_KEY)


def test_legacy_keys_are_read_and_migrated_on_the_next_write(tmp_path):
    bv = make_view()
    adapter.resolve_view(bv, options())
    saved_records, saved_tags = records(bv), state_part(bv, "tags")
    legacy_view(bv, renames=saved_records, tags=saved_tags)  # a database written by an earlier build
    assert adapter.revertible(bv) == (6, 1)
    mutations = len(bv.mutations)
    assert adapter.resolve_view(bv, options()).applied.renamed == 0
    assert len(bv.mutations) == mutations  # nothing new: the database is not touched
    path = tmp_path / "map.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {77: "WSAFromMap"})]))
    outcome = adapter.resolve_view(bv, adapter.Options(map_paths=(str(path),)))
    assert outcome.applied.renamed == 2 and len(records(bv)) == 8 and state_part(bv, "tags") == []
    for key in (adapter.METADATA_KEY, adapter.TAGS_KEY, adapter.LIBRARIES_KEY):
        with pytest.raises(KeyError):
            bv.query_metadata(key)
    assert adapter.revert(bv).restored == 8 and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"


@pytest.mark.parametrize("stored", [
    "not json", "[]", json.dumps({"format": "other", "version": 1}), json.dumps({"version": 1}), 42,
    json.dumps({"format": adapter.STATE_FORMAT, "version": 1, "renames": [{"address": "1"}], "tags": [True]}),
])
def test_a_damaged_state_reads_as_empty(stored):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    legacy_view(bv, renames=[{"address": IAT, "kind": "ImportAddressSymbol", "old": "a", "new": "b"}])
    bv.store_metadata(adapter.STATE_KEY, stored)  # the state wins over the keys of earlier builds
    assert adapter.revertible(bv) == (0, 0) and adapter.revert(bv).restored == 0
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 2 and len(records(bv)) == 2  # a damaged state is rewritten


def test_an_oversized_state_is_neither_read_nor_overwritten(tmp_path, monkeypatch):
    # A state over MAX_RECORDS_TEXT used to read as empty and writable, so the next run replaced every record.
    bv = make_view()
    adapter.resolve_view(bv, options())
    stored = bv.query_metadata(adapter.STATE_KEY)
    assert adapter.revertible(bv) == (6, 1)
    monkeypatch.setattr(adapter, "MAX_RECORDS_TEXT", len(stored) - 1)
    assert adapter.revertible(bv) == (0, 0)
    assert logged(f"the per-view state {adapter.STATE_KEY} is larger than")
    path = tmp_path / "map.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {77: "WSAFromMap"})]))
    assert adapter.resolve_view(bv, adapter.Options(map_paths=(str(path),))).applied.renamed == 2
    assert bv.query_metadata(adapter.STATE_KEY) == stored
    assert adapter.revert(bv).restored == 0 and bv.query_metadata(adapter.STATE_KEY) == stored
    monkeypatch.undo()
    assert adapter.revertible(bv) == (6, 1)


def test_a_state_too_large_to_read_back_is_not_written(monkeypatch):
    bv = make_view()
    monkeypatch.setattr(adapter, "MAX_RECORDS_TEXT", 64)
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 6
    assert any("cannot be reverted" in error for error in outcome.applied.errors)
    with pytest.raises(KeyError):
        bv.query_metadata(adapter.STATE_KEY)


def test_a_state_of_another_version_is_neither_read_nor_overwritten():
    bv = make_view(imports=(("WS2_32.dll", 23), ("WS2_32.dll", 77)))
    newer = json.dumps({"format": adapter.STATE_FORMAT, "version": 2, "tags": [IAT + 4],
                        "renames": [{"address": IAT, "kind": "ImportAddressSymbol", "old": "a", "new": "b"}]})
    bv.store_metadata(adapter.STATE_KEY, newer)
    assert adapter.revertible(bv) == (0, 0)
    assert logged(f"the per-view state {adapter.STATE_KEY} has version '2'")
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 2
    assert bv.query_metadata(adapter.STATE_KEY) == newer  # left exactly as the newer build wrote it
    assert adapter.revert(bv).restored == 0 and bv.query_metadata(adapter.STATE_KEY) == newer
