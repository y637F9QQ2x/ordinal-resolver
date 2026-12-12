from types import SimpleNamespace

import pytest

from ordinal_resolver.core.ordinal_map import OrdinalMap
from ordinal_resolver.core.planner import (
    FOLDED_FIRST,
    NOTE_MISMATCH,
    REASON_BAD_NAME,
    REASON_FOLDED,
    REASON_NO_MAP,
    REASON_NO_MODULE,
    REASON_NOT_IN_MAP,
    REASON_ORDINAL_MISMATCH,
    ImportSymbol,
    Mismatch,
    RenameAction,
    RenamePlan,
    Unresolved,
    build_plan,
    coerce_maps,
    modules_of,
    plan_renames,
)
from sample_maps import DOCUMENT as SAMPLE

MAPS = {("ws2_32", 19): "send", ("ws2_32", 23): "socket", ("oleaut32", 2): "SysAllocString"}


def test_plan_renames_basic():
    actions = plan_renames(["Ordinal_WS2_32_23", "Ordinal_ws2_32_19", "CreateFileW", "Ordinal_OLEAUT32_2"], MAPS)
    assert actions == [
        RenameAction("Ordinal_WS2_32_23", "socket", "ws2_32", 23, 0, "", "socket"),
        RenameAction("Ordinal_ws2_32_19", "send", "ws2_32", 19, 0, "", "send"),
        RenameAction("Ordinal_OLEAUT32_2", "SysAllocString", "oleaut32", 2, 0, "", "SysAllocString"),
    ]
    assert (actions[0].old_name, actions[0].new_name, actions[0].module, actions[0].ordinal) == (
        "Ordinal_WS2_32_23", "socket", "ws2_32", 23)


def test_prefix_is_kept_and_target_recorded():
    (action,) = plan_renames(["__imp_Ordinal_WS2_32_23"], MAPS)
    assert action.new_name == "__imp_socket" and action.target == "socket"


def test_module_hint_resolves_module_less_placeholders():
    symbols = [("#23", "WS2_32"), ("Ordinal_19", "ws2_32.dll", 0x1000), ImportSymbol("#2", 0x2000, "OLEAUT32")]
    assert [(a.new_name, a.address) for a in plan_renames(symbols, MAPS)] == [
        ("socket", 0), ("send", 0x1000), ("SysAllocString", 0x2000)]


def test_unresolved_reasons():
    plan = build_plan([
        ImportSymbol("#23", 0x10),  # no module anywhere
        ImportSymbol("Ordinal_WS2_32_77", 0x20),  # not in the map
        ImportSymbol("Ordinal_WS2_32_23", 0x30, "", 19),  # recorded ordinal disagrees with the name
        ImportSymbol("Ordinal_WS2_32_19", 0x40, "", 19),  # agrees: fine
        "CreateFileW",
    ], MAPS)
    assert plan.unresolved == (
        Unresolved("#23", "", 23, 0x10, REASON_NO_MODULE, "neither the name nor the symbol's namespace names the DLL"),
        Unresolved("Ordinal_WS2_32_77", "ws2_32", 77, 0x20, REASON_NOT_IN_MAP,
                   "the maps know 2 ordinal(s) of ws2_32, but not #77"),
        Unresolved("Ordinal_WS2_32_23", "ws2_32", 23, 0x30, REASON_ORDINAL_MISMATCH,
                   "the name says #23 but the loader recorded #19"),
    )
    assert plan.unresolved[2].explanation == "the name says #23 but the loader recorded #19"
    assert Unresolved("x", "m", 1, 0, "plain reason").explanation == "plain reason"
    assert [a.new_name for a in plan.actions] == ["send"] and plan.ignored == 1 and plan.resolved_count == 1


def test_invalid_resulting_name():
    plan = build_plan(["__imp_Ordinal_M_1"], {("m", 1): "n" * 4095})
    assert plan.actions == () and plan.unresolved[0].reason == REASON_BAD_NAME


def test_duplicates_are_planned_once_per_symbol():
    symbols = [ImportSymbol("Ordinal_WS2_32_23", 0x10, kind="ImportAddressSymbol"),
               ImportSymbol("Ordinal_WS2_32_23", 0x10, kind="ImportAddressSymbol"),
               ImportSymbol("Ordinal_WS2_32_23", 0x99, kind="ExternalSymbol")]
    actions = plan_renames(symbols, MAPS)
    assert [(a.address, a.kind) for a in actions] == [(0x10, "ImportAddressSymbol"), (0x99, "ExternalSymbol")]


def test_name_already_correct_is_not_planned():
    assert plan_renames(["ws2_32#23"], {("ws2_32", 23): "ws2_32#23"}) == []


def test_accepted_symbol_shapes():
    bn_like = SimpleNamespace(name="Ordinal_WS2_32_23", address=0x500, namespace="WS2_32")
    mapping = {"name": "#19", "module": "ws2_32", "address": 0x600, "ordinal": 19, "kind": "ImportAddressSymbol"}
    actions = plan_renames([bn_like, mapping, ["#2", "oleaut32"]], MAPS)
    assert [(a.new_name, a.address, a.kind) for a in actions] == [
        ("socket", 0x500, ""), ("send", 0x600, "ImportAddressSymbol"), ("SysAllocString", 0, "")]
    odd = plan_renames([{"name": "#19", "module": None, "address": -5, "ordinal": True}], MAPS)
    assert odd == []  # no module: unresolved, not an error


@pytest.mark.parametrize("item", [5, None, ("a", "b", 1, 2), (), (5,), {"module": "x"}, SimpleNamespace(addr=1)])
def test_unsupported_symbol_shapes(item):
    with pytest.raises(TypeError):
        build_plan([item], MAPS)


def test_accepted_map_shapes():
    flat = coerce_maps({("WS2_32.dll", 23): "socket"})
    nested = coerce_maps({"ws2_32": {23: "socket", "19": "send"}})
    layered = coerce_maps([{("ws2_32", 23): "first"}, {("ws2_32", 23): "second", ("ws2_32", 1): "accept"}])
    assert dict(flat) == {("ws2_32", 23): "socket"}
    assert dict(nested) == {("ws2_32", 19): "send", ("ws2_32", 23): "socket"}
    assert dict(layered) == {("ws2_32", 1): "accept", ("ws2_32", 23): "first"}
    existing = OrdinalMap(MAPS)
    assert coerce_maps(existing) is existing and len(coerce_maps(None)) == 0


@pytest.mark.parametrize("maps,error", [
    ({("a", 1, 2): "x"}, ValueError), ({5: "x"}, ValueError), ({("a", "x1"): "y"}, ValueError),
    ({("a", True): "y"}, ValueError), ({"a": {"123456": "y"}}, ValueError), ({("a", 1): ""}, ValueError),
    ({"a": "not a mapping"}, ValueError), ("text", TypeError), (5, TypeError),
])
def test_bad_maps(maps, error):
    with pytest.raises(error):
        build_plan(["Ordinal_A_1"], maps)


def test_modules_of():
    assert modules_of(["Ordinal_WS2_32_23", "Ordinal_MFC42_1", ("#5", "OLEAUT32.dll"), "#9", "CreateFileW"]) == [
        "mfc42", "oleaut32", "ws2_32"]


def test_plan_against_a_map_document():
    names = ["Ordinal_WS2_32_19", "Ordinal_WS2_32_23", "Ordinal_OLEAUT32_2", "Ordinal_MFC42_1575",
             "Ordinal_COMCTL32_17"]
    plan = build_plan(names, SAMPLE.ordinal_map("x86", modules_of(names), origin="sample"))
    assert [a.new_name for a in plan.actions] == ["send", "socket", "SysAllocString",
                                                  "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"]
    assert {a.origin for a in plan.actions} == {"sample"}
    assert [(u.module, u.reason) for u in plan.unresolved] == [("comctl32", REASON_NO_MAP)]


def test_plan_is_deterministic():
    symbols = [f"Ordinal_WS2_32_{n}" for n in (23, 19, 23, 1)]
    assert build_plan(symbols, MAPS) == build_plan(list(symbols), dict(reversed(list(MAPS.items()))))
    assert isinstance(build_plan([], {}), RenamePlan) and build_plan([], {}).actions == ()


def test_no_map_versus_ordinal_missing_from_the_map():
    plan = build_plan(["Ordinal_ZZ_1", "Ordinal_WS2_32_99"], MAPS)
    reasons = {u.module: (u.reason, u.detail) for u in plan.unresolved}
    assert reasons["zz"] == (REASON_NO_MAP, "no map, DLL or import library consulted has entries for zz")
    assert reasons["ws2_32"] == (REASON_NOT_IN_MAP, "the maps know 2 ordinal(s) of ws2_32, but not #99")


def test_origin_is_carried_into_the_action():
    maps = OrdinalMap()
    maps.add("ws2_32", 23, "socket", origin="C:/maps/net.json")
    (action,) = build_plan(["__imp_Ordinal_WS2_32_23"], maps).actions
    assert action.origin == "C:/maps/net.json" and action.prefix == "__imp_" and action.note == ""
    assert RenameAction("a", "b", "m", 1).prefix == ""
    assert RenameAction("a", "j_b", "m", 1, target="c").prefix == ""


def _folded_maps():
    maps = OrdinalMap()
    maps.add_candidates("mfc42", 300, ["?A@@YAXXZ", "?B@@YAXXZ", "?C@@YAXXZ"], origin="vendor.lib")
    maps.add("mfc42", 301, "?D@@YAXXZ")
    return maps


def test_folded_ordinals_are_reported_by_default():
    plan = build_plan([ImportSymbol("Ordinal_MFC42_300", 0x10, kind="ImportAddressSymbol")], _folded_maps())
    (item,) = plan.unresolved
    assert item.reason == REASON_FOLDED and plan.actions == ()
    assert item.detail == "the code is shared by ?A@@YAXXZ, ?B@@YAXXZ, ?C@@YAXXZ" and item.kind == "ImportAddressSymbol"


def test_folded_ordinals_can_take_the_first_candidate():
    plan = build_plan(["j_Ordinal_MFC42_300", "Ordinal_MFC42_301"], _folded_maps(), folded=FOLDED_FIRST)
    first, second = plan.actions
    assert (first.new_name, first.target, first.origin) == ("j_?A@@YAXXZ", "?A@@YAXXZ", "vendor.lib")
    assert first.note == "identical code folding; the same code is also ?B@@YAXXZ, ?C@@YAXXZ"
    assert second.new_name == "?D@@YAXXZ" and second.note == ""
    with pytest.raises(ValueError):
        build_plan([], {}, folded="random")


def test_mismatched_existing_names_are_listed():
    verify = OrdinalMap(origin="vendor.lib")
    verify.add("ws2_32", 115, "WSAStartup", origin="vendor.lib")
    verify.add("ws2_32", 23, "socket", origin="vendor.lib")
    verify.add("ws2_32", 50, "9th", origin="vendor.lib")
    symbols = [
        ImportSymbol("WSAStartupBogus", 0x10, "WS2_32", 115, "ImportAddressSymbol", True),
        ImportSymbol("WSAStartupBogus", 0x10, "WS2_32", 115, "ImportAddressSymbol", True),  # duplicate: once
        ImportSymbol("socket", 0x14, "WS2_32", 23, "ImportAddressSymbol", True),  # agrees
        ImportSymbol("_9th", 0x18, "WS2_32", 50, "ImportAddressSymbol", True),  # agrees after the loader prefix
        ImportSymbol("CreateFileW", 0x1C, "KERNEL32", 0x89, "ImportAddressSymbol", False),  # imported by name
        ImportSymbol("Other", 0x20, "WS2_32", 116, "ImportAddressSymbol", True),  # no entry in the map
        ImportSymbol("NoModule", 0x24, "", 115, "ExternalSymbol", True),
        ImportSymbol("NoOrdinal", 0x28, "WS2_32", 0, "ExternalSymbol", True),
    ]
    plan = build_plan(symbols, {}, verify=verify)
    assert plan.mismatches == (Mismatch("WSAStartupBogus", "ws2_32", 115, 0x10, "ImportAddressSymbol", "WSAStartup",
                                        "vendor.lib"),)
    assert plan.actions == () and plan.ignored == 8
    assert build_plan(symbols, {}).mismatches == ()  # nothing to verify against


def test_mismatched_names_can_be_renamed():
    verify = OrdinalMap()
    verify.add("ws2_32", 115, "WSAStartup", origin="vendor.lib")
    plan = build_plan([ImportSymbol("Wrong", 0x10, "WS2_32", 115, "ImportAddressSymbol", True)], {}, verify=verify,
                      rename_mismatched=True)
    (action,) = plan.actions
    assert (action.old_name, action.new_name, action.target, action.origin, action.note) == (
        "Wrong", "WSAStartup", "WSAStartup", "vendor.lib", NOTE_MISMATCH)


def test_mapping_symbols_can_say_by_ordinal():
    verify = OrdinalMap()
    verify.add("m", 1, "Right")
    item = {"name": "Wrong", "module": "m", "ordinal": 1, "address": 4, "kind": "ImportAddressSymbol",
            "by_ordinal": True}
    assert build_plan([item], {}, verify=verify).mismatches[0].expected == "Right"
    item["by_ordinal"] = "yes"  # only True counts
    assert build_plan([item], {}, verify=verify).mismatches == ()
