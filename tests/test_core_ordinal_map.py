"""Ordinal maps: the lookup model, the document format and PE-derived tables (core.ordinal_map).

Map files on disk are tested in test_map_files.py.
"""

import gzip
import json
import zlib

import pytest

from ordinal_resolver.core import ordinal_map as om
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import (
    FORMAT,
    MapDocument,
    MapTable,
    OrdinalMap,
    build_from_pe,
    compress,
    decode_document,
    encode_document,
    gunzip_limited,
    table_from_pe,
)
from pe_synth import IMAGE_FILE_MACHINE_AMD64, Export, build_pe, named


# ------------------------------------------------------------------ OrdinalMap


def test_ordinal_map_normalises_module_keys():
    m = OrdinalMap()
    assert m.add("C:\\Windows\\System32\\WS2_32.DLL", 23, "socket") is True
    assert m.lookup("ws2_32", 23) == "socket" and m.lookup("WS2_32.dll", 23) == "socket"
    assert m[("Ws2_32", 23)] == "socket" and ("ws2_32.dll", 23) in m
    assert m.lookup("ws2_32", 24) is None and m.lookup("", 23) is None and m.lookup("ws2_32", -1) is None
    assert len(m) == 1 and list(m) == [("ws2_32", 23)] and m.modules() == ["ws2_32"]


@pytest.mark.parametrize("key", [("ws2_32", 99), ("ws2_32",), "ws2_32", ("ws2_32", "23"), ("ws2_32", True), 5])
def test_ordinal_map_missing_or_malformed_keys(key):
    m = OrdinalMap({("ws2_32", 23): "socket"})
    with pytest.raises(KeyError):
        m[key]
    assert key not in m


def test_ordinal_map_add_rules():
    m = OrdinalMap()
    assert m.add("a", 1, "one")
    assert m.add("a", 1, "uno") is False and m.lookup("a", 1) == "one"
    assert m.add("a", 1, "uno", overwrite=True) and m.lookup("a", 1) == "uno"
    for module, ordinal, name in [("", 1, "x"), ("a", -1, "x"), ("a", 65536, "x"), ("a", True, "x"),
                                  ("a", 1.0, "x"), (None, 1, "x"), ("a", 2, ""), ("a", 2, "bad\x00"),
                                  ("a", 2, 7), ("a", 2, "n" * 4097)]:
        with pytest.raises(ValueError):
            m.add(module, ordinal, name)


def test_ordinal_map_iteration_is_sorted_and_comparable():
    m = OrdinalMap([(("zz", 2), "b"), (("aa", 9), "c"), (("zz", 1), "a")])
    assert list(m) == [("aa", 9), ("zz", 1), ("zz", 2)]
    assert dict(m) == {("aa", 9): "c", ("zz", 1): "a", ("zz", 2): "b"}
    assert m == {("aa", 9): "c", ("zz", 1): "a", ("zz", 2): "b"}
    assert m.ordinals("ZZ.dll") == {1: "a", 2: "b"} and "3 entries" in repr(m)
    with pytest.raises(ValueError):
        OrdinalMap([("not-a-pair", "x")])


def test_ordinal_map_merge_precedence():
    first = OrdinalMap({("m", 1): "first", ("m", 2): "two"})
    second = OrdinalMap({("m", 1): "second", ("m", 3): "three"})
    merged = first.merged(second)
    assert dict(merged) == {("m", 1): "first", ("m", 2): "two", ("m", 3): "three"}
    assert dict(first.merged(second, overwrite=True))[("m", 1)] == "second"
    assert len(first) == 2  # merged() leaves the original alone
    copy = first.copy()
    copy.add("m", 9, "nine")
    assert ("m", 9) not in first
    assert first.update_from(second) == 1


# ------------------------------------------------------------------ MapTable / MapDocument


def test_map_table_create_normalises_and_sorts():
    table = MapTable.create("WS2_32.DLL", "x86_64", {23: "socket", 19: "send"}, "test")
    assert table == MapTable("ws2_32", "x64", ((19, "send"), (23, "socket")), "test")
    assert table.as_dict() == {19: "send", 23: "socket"} and len(table) == 2
    assert MapTable.create("m", "any", [(1, "a"), (1, "a")]).ordinals == ((1, "a"),)


@pytest.mark.parametrize("module,arch,ordinals,source", [
    ("", "any", {}, ""), ("m", "sparc", {}, ""), ("m", "any", {-1: "x"}, ""), ("m", "any", {70000: "x"}, ""),
    ("m", "any", {1: ""}, ""), ("m", "any", [(1, "a"), (1, "b")], ""), ("m", "any", {}, 5),
    ("m", "any", {}, "s" * 5000), ("m", "any", {True: "x"}, ""),
])
def test_map_table_create_rejects_bad_input(module, arch, ordinals, source):
    with pytest.raises(ValueError):
        MapTable.create(module, arch, ordinals, source)


def _document():
    return MapDocument.create([
        MapTable.create("ws2_32", "x64", {500: "WEP64"}),
        MapTable.create("ws2_32", "any", {19: "send", 23: "socket", 500: "WEP"}),
        MapTable.create("mfc42", "x86", {1575: "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"}),
    ], "unit test")


def test_document_ordinal_map_per_architecture():
    doc = _document()
    assert [(t.module, t.arch) for t in doc.tables] == [("mfc42", "x86"), ("ws2_32", "any"), ("ws2_32", "x64")]
    assert doc.modules() == ["mfc42", "ws2_32"] and doc.arches("WS2_32.dll") == ["any", "x64"]
    assert doc.entry_count() == 5
    x64 = doc.ordinal_map("x86_64")
    assert x64.lookup("ws2_32", 500) == "WEP64" and x64.lookup("ws2_32", 19) == "send"
    assert x64.lookup("mfc42", 1575) is None
    x86 = doc.ordinal_map("i386")
    assert x86.lookup("ws2_32", 500) == "WEP" and x86.lookup("mfc42", 1575).startswith("?AfxWinInit")
    unknown = doc.ordinal_map("")
    assert unknown.lookup("ws2_32", 500) == "WEP" and unknown.lookup("mfc42", 1575) is None
    assert dict(doc.ordinal_map("any")) == dict(unknown) == dict(doc.ordinal_map("sparc"))
    assert doc.ordinal_map("x64", modules=["MFC42.dll"]).modules() == []
    assert doc.ordinal_map("x86", modules=["MFC42.dll"]).modules() == ["mfc42"]


def test_document_rejects_duplicate_tables_and_bad_source():
    table = MapTable.create("m", "any", {1: "a"})
    with pytest.raises(ValueError):
        MapDocument.create([table, table])
    with pytest.raises(ValueError):
        MapDocument.create([table], "s" * 5000)


def test_document_merge_prefers_self():
    mine = MapDocument.create([MapTable.create("m", "any", {1: "mine"})], "mine")
    theirs = MapDocument.create([MapTable.create("m", "any", {1: "theirs", 2: "two"}),
                                 MapTable.create("n", "x86", {3: "three"}, "n-src")], "theirs")
    merged = mine.merged(theirs)
    assert merged.source == "mine"
    assert dict(merged.ordinal_map("x86")) == {("m", 1): "mine", ("m", 2): "two", ("n", 3): "three"}
    assert [t.source for t in merged.tables] == ["", "n-src"]


# ------------------------------------------------------------------ encoding round trips


def test_encode_known_answer():
    doc = MapDocument.create([MapTable.create("ws2_32", "any", {23: "socket", 19: "send"}, "unit")], "s")
    text = encode_document(doc).decode("utf-8")
    assert json.loads(text) == {"format": FORMAT, "version": 1, "source": "s", "tables": [
        {"module": "ws2_32", "arch": "any", "source": "unit", "ordinals": {"19": "send", "23": "socket"}}]}
    assert text.endswith("\n") and text.index('"19"') < text.index('"23"')


@pytest.mark.parametrize("compressed", [False, True])
def test_round_trip(compressed):
    doc = _document()
    blob = encode_document(doc)
    if compressed:
        blob = compress(blob)
        assert blob[:2] == b"\x1f\x8b"
    assert decode_document(blob) == doc
    assert decode_document(bytearray(blob)) == doc and decode_document(memoryview(blob)) == doc


def test_encoding_is_deterministic():
    tables = [MapTable.create("b", "x86", {2: "two", 1: "one"}), MapTable.create("a", "any", {5: "five"})]
    first = encode_document(MapDocument.create(tables))
    second = encode_document(MapDocument.create(list(reversed(tables))))
    assert first == second
    assert compress(first) == compress(second)


def test_decode_accepts_bom_and_defaults_arch_to_any():
    payload = {"format": FORMAT, "version": 1, "tables": [{"module": "WS2_32.dll", "ordinals": {"23": "socket"}}]}
    doc = decode_document(b"\xef\xbb\xbf" + json.dumps(payload).encode())
    assert doc.tables == (MapTable("ws2_32", "any", ((23, "socket"),), ""),)


def _doc_bytes(table=None, **top):
    payload = {"format": FORMAT, "version": 1,
               "tables": [table if table is not None else {"module": "m", "arch": "any", "ordinals": {"1": "a"}}]}
    payload.update(top)
    return json.dumps(payload).encode()


@pytest.mark.parametrize("blob,message", [
    (b"[]", "must be a JSON object"),
    (b'{"format": "other", "version": 1, "tables": []}', "not an"),
    (_doc_bytes(version=2), "unsupported map version"),
    (_doc_bytes(version="1"), "unsupported map version"),
    (_doc_bytes(version=True), "unsupported map version"),
    (_doc_bytes(version=1.0), "unsupported map version"),
    (_doc_bytes(source=5), "'source' must be"),
    (_doc_bytes(tables={}), "'tables' must be a list"),
    (_doc_bytes(table=[1]), "must be an object"),
    (_doc_bytes(table={"module": "", "ordinals": {}}), "invalid module"),
    (_doc_bytes(table={"module": 5, "ordinals": {}}), "invalid module"),
    (_doc_bytes(table={"module": "m", "arch": "sparc", "ordinals": {}}), "unknown architecture"),
    (_doc_bytes(table={"module": "m", "arch": 64, "ordinals": {}}), "unknown architecture"),
    (_doc_bytes(table={"module": "m", "ordinals": []}), "'ordinals' must be an object"),
    (_doc_bytes(table={"module": "m", "source": [], "ordinals": {}}), "'source' must be"),
    (_doc_bytes(table={"module": "m", "ordinals": {"01": "a"}}), "leading zeros"),
    (_doc_bytes(table={"module": "m", "ordinals": {"-1": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {"1.0": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {" 1": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {"": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {"\u0661": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {"123456": "a"}}), "decimal"),
    (_doc_bytes(table={"module": "m", "ordinals": {"65536": "a"}}), "above 65535"),
    (_doc_bytes(table={"module": "m", "ordinals": {"1": ""}}), "invalid name"),
    (_doc_bytes(table={"module": "m", "ordinals": {"1": 5}}), "invalid name"),
    (_doc_bytes(table={"module": "m", "ordinals": {"1": "a\nb"}}), "invalid name"),
    (_doc_bytes(table={"module": "m", "ordinals": {"1": "n" * 4097}}), "invalid name"),
    (b'{"format": "ordinal-resolver-map", "format": "x"}', "duplicate JSON key"),
    (b'{"format": "ordinal-resolver-map", "version": NaN}', "constant NaN"),
    (b'{"format": "ordinal-resolver-map", "version": -Infinity}', "constant -Infinity"),
    (b"\xff\xfe{}", "not valid UTF-8"),
    (b'{"format": ', "not valid JSON"),
    (b"", "not valid JSON"),
    (b"[" * 9 + b"]" * 9, "nesting deeper"),
    (b'{"a": "[[[[[[[[[[\\"[[[[[[[[["}' + b"", "not an"),  # brackets inside strings do not count
])
def test_decode_rejects(blob, message):
    with pytest.raises(ParseError, match=message):
        decode_document(blob)


def test_decode_rejects_duplicate_tables():
    payload = {"format": FORMAT, "version": 1, "tables": [
        {"module": "M.dll", "ordinals": {}}, {"module": "m", "arch": "any", "ordinals": {}}]}
    with pytest.raises(ParseError, match="second table"):
        decode_document(json.dumps(payload).encode())


def test_decode_rejects_duplicate_ordinal_keys():
    blob = b'{"format": "ordinal-resolver-map", "version": 1, "tables": [{"module": "m", "ordinals": {"1": "a", "1": "b"}}]}'
    with pytest.raises(ParseError, match="duplicate JSON key"):
        decode_document(blob)


def test_decode_limits(monkeypatch):
    monkeypatch.setattr(om, "MAX_TABLES", 1)
    two = {"format": FORMAT, "version": 1, "tables": [{"module": "a", "ordinals": {}}, {"module": "b", "ordinals": {}}]}
    with pytest.raises(ParseError, match="more than 1 tables"):
        decode_document(json.dumps(two).encode())
    monkeypatch.setattr(om, "MAX_TABLES", 10)
    monkeypatch.setattr(om, "MAX_TOTAL_ENTRIES", 2)
    three = {"format": FORMAT, "version": 1, "tables": [{"module": "a", "ordinals": {"1": "x", "2": "y", "3": "z"}}]}
    with pytest.raises(ParseError, match="entries in total"):
        decode_document(json.dumps(three).encode())
    monkeypatch.setattr(om, "MAX_JSON_BYTES", 10)
    with pytest.raises(ParseError, match="exceeds 10 bytes"):
        decode_document(json.dumps(two).encode())
    with pytest.raises(ParseError, match="exceeds 10 bytes"):
        decode_document(compress(json.dumps(two).encode()))


def test_container_bound_covers_every_valid_document():
    assert om.MAX_JSON_CONTAINERS == om.MAX_TOTAL_ENTRIES + 4 * om.MAX_TABLES + 4096
    assert om.MAX_JSON_CONTAINERS >= 2 + 3 * om.MAX_TABLES + om.MAX_TOTAL_ENTRIES
    assert om.MAX_JSON_BYTES == om.MAX_FILE_BYTES == 16 * 1024 * 1024


def test_dense_containers_are_rejected_before_json_loads(monkeypatch):
    # A few KiB of gzip inflate to millions of empty arrays; they are counted before json.loads runs.
    bomb = compress(b"[" + b"[]," * (om.MAX_JSON_CONTAINERS + 1) + b"[]]")

    def forbidden(*args, **kwargs):
        raise AssertionError("json.loads must not run")

    monkeypatch.setattr(om.json, "loads", forbidden)
    with pytest.raises(ParseError, match="objects and arrays"):
        decode_document(bomb)


def test_brackets_inside_strings_are_not_containers(monkeypatch):
    monkeypatch.setattr(om, "MAX_JSON_CONTAINERS", 10)
    quoted = "[{" * 1000 + '\\"[' * 100
    doc = decode_document(_doc_bytes(source=quoted))
    assert doc.source == quoted and len(doc.tables) == 1
    with pytest.raises(ParseError, match="more than 10 objects and arrays"):
        decode_document(b"[" + b"[]," * 10 + b"[]]")


def test_long_candidate_lists_stop_early(monkeypatch):
    calls = []
    original = om.is_valid_symbol_name

    def counting(name):
        calls.append(name)
        return original(name)

    monkeypatch.setattr(om, "is_valid_symbol_name", counting)
    assert om._valid_candidates([f"n{i}" for i in range(200_000)]) is None
    assert len(calls) <= om.MAX_CANDIDATES + 1


def test_decode_rejects_a_huge_candidate_list():
    table = {"module": "m", "ordinals": {}, "candidates": {"7": [f"n{i}" for i in range(200_000)]}}
    with pytest.raises(ParseError, match="candidates of ordinal 7 must be 2 to 64 distinct valid names"):
        decode_document(_doc_bytes(table=table))


def test_gzip_inflating_past_the_json_limit_is_rejected():
    with pytest.raises(ParseError, match="exceeds"):
        decode_document(compress(b" " * (om.MAX_JSON_BYTES + 1)))


def test_decode_rejects_too_many_ordinals_in_a_table(monkeypatch):
    monkeypatch.setattr(om, "MAX_ORDINAL", 1)
    blob = _doc_bytes(table={"module": "m", "ordinals": {"0": "a", "1": "b", "2": "c"}})
    with pytest.raises(ParseError, match="more than 2 ordinals"):
        decode_document(blob)


def test_decode_needs_bytes():
    with pytest.raises(TypeError):
        decode_document("{}")  # type: ignore[arg-type]


def test_huge_integers_are_rejected_as_parse_errors():
    blob = b'{"format": "ordinal-resolver-map", "version": ' + b"9" * 5000 + b', "tables": []}'
    with pytest.raises(ParseError):
        decode_document(blob)


# ------------------------------------------------------------------ gzip


def test_gunzip_limits():
    payload = b"\0" * 100_000
    blob = gzip.compress(payload)
    assert gunzip_limited(blob, 100_000) == payload
    with pytest.raises(ParseError, match="exceeds 99999 bytes"):
        gunzip_limited(blob, 99_999)  # zip-bomb style input stops at the cap
    with pytest.raises(ParseError, match="truncated"):
        gunzip_limited(blob[:-12], 200_000)
    with pytest.raises(ParseError, match="after the gzip stream"):
        gunzip_limited(blob + b"junk", 200_000)
    with pytest.raises(ParseError, match="corrupt gzip"):
        gunzip_limited(b"\x1f\x8b\x08\x00" + b"\xff" * 20, 1000)
    with pytest.raises(ParseError):
        gunzip_limited(zlib.compress(b"not gzip"), 1000)


def test_compress_is_deterministic_and_gzip_compatible():
    data = encode_document(_document())
    assert compress(data) == compress(data) and gzip.decompress(compress(data)) == data
    assert compress(data)[4:8] == b"\0\0\0\0"  # mtime field is zero


# ------------------------------------------------------------------ PE-derived maps


def test_build_from_pe():
    built = build_pe([named(19, "send"), named(23, "socket"), Export(30), named(31, "alias_a", "alias_b")],
                     base=19, dll_name="WS2_32.dll")
    assert build_from_pe("C:/Windows/System32/WS2_32.DLL", built.data) == {
        ("ws2_32", 19): "send", ("ws2_32", 23): "socket", ("ws2_32", 31): "alias_a"}
    assert build_from_pe(None, built.data) == build_from_pe("", built.data) == build_from_pe("ws2_32", built.data)


def test_build_from_pe_image_layout():
    built = build_pe([named(1, "first")], layout="image", dll_name="img.dll")
    assert build_from_pe(None, built.data, layout="image") == {("img", 1): "first"}


def test_build_from_pe_needs_a_module_name():
    built = build_pe([named(1, "x")], dll_name=None)
    with pytest.raises(ParseError, match="module name unknown"):
        build_from_pe(None, built.data)


def test_build_from_pe_skips_unusable_names_and_ordinals():
    built = build_pe([named(0xFFFF, "last"), named(0x10000, "beyond"), named(0xFFFE, "bad\x01name")], base=0xFFFE)
    assert build_from_pe("m", built.data) == {("m", 0xFFFF): "last"}


def test_table_from_pe_architecture():
    x64 = build_pe([named(1, "a")], pe32_plus=True)
    assert table_from_pe("m.dll", x64.data).arch == "x64"
    assert table_from_pe("m.dll", x64.data, arch="x86").arch == "x86"
    assert table_from_pe("m.dll", x64.data, arch="sparc").arch == "any"
    odd = build_pe([named(1, "a")], machine=0x0200)  # IA-64 has no table architecture
    assert table_from_pe("m.dll", odd.data).arch == "any"
    assert table_from_pe("m.dll", x64.data, source="unit").source == "unit"
    assert table_from_pe("m.dll", build_pe([named(1, "a")], machine=IMAGE_FILE_MACHINE_AMD64).data).arch == "x64"
