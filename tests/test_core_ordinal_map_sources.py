"""Origins, conflicts, folded-code candidates and forwarders in ordinal maps (core.ordinal_map)."""

import json

import pytest

from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import (
    MAX_CANDIDATES,
    Conflict,
    MapDocument,
    MapTable,
    OrdinalMap,
    decode_document,
    encode_document,
    forwarder_names,
    ordinal_forwarders,
    table_from_export_directory,
    table_from_pe,
)
from ordinal_resolver.core.pe_exports import Forwarder, parse_export_directory
from pe_synth import Export, build_pe, named


def test_origins_are_kept_and_merged():
    first = OrdinalMap()
    first.add("WS2_32.dll", 23, "socket", origin="C:/a.json")
    assert first.origin("ws2_32", 23) == "C:/a.json" and first.origin("ws2_32", 1) == "" and first.origin("", 1) == ""
    merged = OrdinalMap()
    merged.update_from(first)
    assert merged.origin("ws2_32", 23) == "C:/a.json"
    relabelled = OrdinalMap()
    relabelled.update_from(first, origin="vendor.lib")
    assert relabelled.origin("ws2_32", 23) == "vendor.lib"
    plain = OrdinalMap()
    plain.update_from({("ws2_32", 1): "accept"})
    assert plain.origin("ws2_32", 1) == ""
    assert OrdinalMap({("m", 1): "x"}, origin="init").origin("m", 1) == "init"
    copy = first.copy()
    copy.add("ws2_32", 23, "other", overwrite=True, origin="new")
    assert first.origin("ws2_32", 23) == "C:/a.json" and copy.origin("ws2_32", 23) == "new"


def test_conflicts_are_collected():
    kept = OrdinalMap()
    kept.add("ws2_32", 23, "socket", origin="C:/x64/ws2_32.dll")
    kept.add("ws2_32", 19, "send", origin="C:/x64/ws2_32.dll")
    other = OrdinalMap()
    other.add("ws2_32", 23, "WSASocketA", origin="vendor.lib")
    other.add("ws2_32", 19, "send", origin="vendor.lib")  # same name: no conflict
    other.add("ws2_32", 3, "closesocket", origin="vendor.lib")
    conflicts = []
    assert kept.update_from(other, conflicts=conflicts) == 1
    assert conflicts == [Conflict("ws2_32", 23, "socket", "C:/x64/ws2_32.dll", "WSASocketA", "vendor.lib")]
    assert kept.update_from(other) == 0  # without a list, nothing is collected


def test_module_counts():
    maps = OrdinalMap()
    maps.add("ws2_32", 1, "a")
    maps.add("ws2_32", 1, "b", overwrite=True)
    maps.add("ws2_32", 2, "c")
    assert maps.module_size("WS2_32.DLL") == 2 and maps.module_size("other") == 0
    assert maps.has_module("ws2_32") and not maps.has_module("other") and not maps.has_module("")
    maps.add_candidates("mfc42", 5, ["A", "B"])
    assert maps.has_module("mfc42") and maps.module_size("mfc42") == 0


class _NoScan(dict):
    """Candidates that fail the test when has_module walks all of them."""

    def __iter__(self):
        raise AssertionError("has_module scanned every candidate")


def test_has_module_does_not_scan_the_candidates():
    # The planner asks once per unresolved placeholder; a scan made that O(placeholders x candidates).
    maps = OrdinalMap()
    maps.add_candidates("mfc42", 5, ["A", "B"])
    maps.add_candidates("mfc42", 5, ["C", "D"], overwrite=True)
    copied, kept, dropped = maps.copy(), maps.subset(["MFC42.DLL"]), maps.subset(["other"])
    for view in (maps, copied, kept, dropped):
        view._candidates = _NoScan(view._candidates)
    assert maps.has_module("mfc42") and not maps.has_module("ws2_32")
    assert copied.has_module("mfc42") and kept.has_module("mfc42") and not dropped.has_module("mfc42")


def test_candidates():
    maps = OrdinalMap()
    assert maps.add_candidates("MFC42.DLL", 300, ["A", "B", "A", "C"], origin="vendor.lib")
    assert maps.candidates("mfc42", 300) == ("A", "B", "C") and maps.candidate_origin("mfc42", 300) == "vendor.lib"
    assert maps.candidates("mfc42", 301) == () and maps.candidate_origin("mfc42", 301) == ""
    assert maps.candidates("", 300) == ()
    assert not maps.add_candidates("mfc42", 300, ["X", "Y"])
    assert maps.add_candidates("mfc42", 300, ["X", "Y"], overwrite=True)
    assert maps.candidate_count() == 1 and len(maps) == 0  # candidates are not mapping entries
    assert maps.candidate_items() == [(("mfc42", 300), ("X", "Y"), "")]
    for bad in (["only"], ["A", "A"], ["A", ""], "AB", [f"n{i}" for i in range(MAX_CANDIDATES + 1)]):
        with pytest.raises(ValueError):
            maps.add_candidates("mfc42", 1, bad)
    with pytest.raises(ValueError):
        maps.add_candidates("mfc42", 70000, ["A", "B"])


def test_candidates_travel_with_merges_copies_and_subsets():
    source = OrdinalMap()
    source.add_candidates("mfc42", 300, ["A", "B"], origin="vendor.lib")
    source.add("mfc42", 1, "One", origin="vendor.lib")
    source.add("ws2_32", 23, "socket")
    target = OrdinalMap()
    target.update_from(source)
    assert target.candidates("mfc42", 300) == ("A", "B") and target.candidate_origin("mfc42", 300) == "vendor.lib"
    relabelled = OrdinalMap()
    relabelled.update_from(source, origin="x")
    assert relabelled.candidate_origin("mfc42", 300) == "x"
    assert source.copy().candidates("mfc42", 300) == ("A", "B")
    subset = source.subset(["MFC42"])
    assert dict(subset) == {("mfc42", 1): "One"} and subset.candidates("mfc42", 300) == ("A", "B")
    assert subset.origin("mfc42", 1) == "vendor.lib" and len(source.subset(["ws2_32"]).candidate_items()) == 0


def test_tables_with_candidates_round_trip():
    table = MapTable.create("mfc42", "x86", {1: "One"}, "test", candidates={300: ["A", "B"], 2: ("C", "D")})
    assert table.candidates == ((2, ("C", "D")), (300, ("A", "B")))
    document = MapDocument.create([table], "doc")
    payload = json.loads(encode_document(document))
    assert payload["tables"][0]["candidates"] == {"2": ["C", "D"], "300": ["A", "B"]}
    assert decode_document(encode_document(document)) == document
    assert document.candidate_count() == 2 and document.entry_count() == 1
    plain = MapDocument.create([MapTable.create("ws2_32", "any", {1: "x"})])
    assert "candidates" not in json.loads(encode_document(plain))["tables"][0]
    assert MapTable.create("m", "any", {}, candidates=[(1, ["A", "B"]), (1, ["A", "B"])]).candidates == (
        (1, ("A", "B")),)


@pytest.mark.parametrize("candidates", [
    {1: ["Named", "Other"]},  # ordinal 1 already has a name
    {70000: ["A", "B"]},
    {5: ["A"]},
    {5: "AB"},
    [(5, ["A", "B"]), (5, ["C", "D"])],
])
def test_bad_table_candidates(candidates):
    with pytest.raises(ValueError):
        MapTable.create("mfc42", "x86", {1: "Named"}, candidates=candidates)


def _document(candidates):
    return json.dumps({"format": "ordinal-resolver-map", "version": 1, "tables": [
        {"module": "mfc42", "arch": "x86", "ordinals": {"1": "One"}, "candidates": candidates}]}).encode()


@pytest.mark.parametrize("candidates,message", [
    ([], "'candidates' must be an object"),
    ({"1": ["A", "B"]}, "both a name and candidates"),
    ({"2": ["A"]}, "2 to 64 distinct valid names"),
    ({"2": ["A", "A"]}, "2 to 64 distinct valid names"),
    ({"2": "AB"}, "2 to 64 distinct valid names"),
    ({"2": ["A", 5]}, "2 to 64 distinct valid names"),
    ({"02": ["A", "B"]}, "leading zeros"),
])
def test_bad_document_candidates(candidates, message):
    with pytest.raises(ParseError, match=message):
        decode_document(_document(candidates))


def test_document_candidate_counts_are_capped(monkeypatch):
    from ordinal_resolver.core import ordinal_map

    monkeypatch.setattr(ordinal_map, "MAX_TOTAL_ENTRIES", 2)
    with pytest.raises(ParseError, match="more than 2 entries"):
        decode_document(_document({"2": ["A", "B"], "3": ["C", "D"]}))
    monkeypatch.setattr(ordinal_map, "MAX_TOTAL_ENTRIES", 100)
    monkeypatch.setattr(ordinal_map, "MAX_ORDINAL", 0)
    lists = json.dumps({"format": "ordinal-resolver-map", "version": 1, "tables": [
        {"module": "mfc42", "ordinals": {}, "candidates": {"2": ["A", "B"], "3": ["C", "D"]}}]}).encode()
    with pytest.raises(ParseError, match="more than 1 candidate lists"):
        decode_document(lists)


def test_document_ordinal_map_carries_candidates_by_architecture():
    document = MapDocument.create([
        MapTable.create("mfc42", "any", {}, candidates={5: ["AnyA", "AnyB"], 6: ["SixA", "SixB"]}),
        MapTable.create("mfc42", "x86", {6: "Six"}, candidates={5: ["X86A", "X86B"]}),
    ])
    x86 = document.ordinal_map("x86", origin="vendor.lib")
    assert x86.candidates("mfc42", 5) == ("X86A", "X86B") and x86.lookup("mfc42", 6) == "Six"
    assert x86.candidate_origin("mfc42", 5) == "vendor.lib" and x86.origin("mfc42", 6) == "vendor.lib"
    neutral = document.ordinal_map("")
    assert neutral.candidates("mfc42", 5) == ("AnyA", "AnyB") and neutral.candidates("mfc42", 6) == ("SixA", "SixB")


def test_architecture_candidates_win_over_an_any_name():
    # The x86 table folds ordinal 5; the "any" table's plain name for it must not be used on x86.
    document = MapDocument.create([
        MapTable.create("mfc42", "any", {5: "AnyName", 7: "Seven"}),
        MapTable.create("mfc42", "x86", {}, candidates={5: ["X86A", "X86B"]}),
    ])
    x86 = document.ordinal_map("x86", origin="vendor.lib")
    assert x86.lookup("mfc42", 5) is None and x86.candidates("mfc42", 5) == ("X86A", "X86B")
    assert x86.lookup("mfc42", 7) == "Seven"
    # Other architectures (and none) still get the "any" name.
    for arch in ("x86_64", ""):
        other = document.ordinal_map(arch)
        assert other.lookup("mfc42", 5) == "AnyName" and other.candidates("mfc42", 5) == ()


def test_merged_documents_keep_candidates_without_a_name():
    first = MapDocument.create([MapTable.create("m", "any", {1: "One"}, candidates={2: ["A", "B"]})])
    second = MapDocument.create([MapTable.create("m", "any", {2: "Two"}, candidates={3: ["C", "D"]})])
    merged = first.merged(second)
    (table,) = merged.tables
    assert table.as_dict() == {1: "One", 2: "Two"} and table.candidates == ((3, ("C", "D")),)


def test_forwarders_name_ordinal_only_exports():
    exports = [named(1, "Plain"), Export(2, forwarder="USER32.AppendMenuW"), Export(3, forwarder="WS2_32.#23"),
               Export(4, ("NamedForward",), forwarder="NTDLL.RtlAllocateHeap"), Export(5),
               Export(6, forwarder="broken"), Export(7, forwarder=".#5")]
    directory = parse_export_directory(build_pe(exports, dll_name="shlwapi.dll").data)
    assert forwarder_names(directory) == {2: "AppendMenuW"}
    assert ordinal_forwarders(directory) == {3: Forwarder("WS2_32", None, 23)}
    # Base + index can pass 65535; no import can name such an exporter ordinal.
    high = parse_export_directory(build_pe([named(0xFFFF, "x"), Export(0x10000, forwarder="WS2_32.#23")],
                                           base=0xFFFF).data)
    assert ordinal_forwarders(high) == {}
    table = table_from_export_directory(directory)
    assert table.as_dict() == {1: "Plain", 2: "AppendMenuW", 4: "NamedForward"}
    assert table_from_export_directory(directory, forwarders=False).as_dict() == {1: "Plain", 4: "NamedForward"}
    data = build_pe(exports, dll_name="shlwapi.dll").data
    assert table_from_pe(None, data, forwarders=False).as_dict() == {1: "Plain", 4: "NamedForward"}


def test_forwarders_above_ordinal_65535_are_ignored():
    built = build_pe([Export(0xFFFF, forwarder="USER32.Last"), Export(0x10000, forwarder="USER32.TooHigh")],
                     base=0xFFFF)
    directory = parse_export_directory(built.data)
    assert forwarder_names(directory) == {0xFFFF: "Last", 0x10000: "TooHigh"}
    assert table_from_export_directory(directory, "x").as_dict() == {0xFFFF: "Last"}
