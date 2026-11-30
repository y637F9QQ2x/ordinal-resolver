import gzip
import json
import os
import sys
import zlib
from pathlib import Path

import pytest

from ordinal_resolver.core import ordinal_map as om
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import (
    BUNDLED_SUFFIX,
    FORMAT,
    MapDocument,
    MapTable,
    OrdinalMap,
    build_from_pe,
    bundled_modules,
    compress,
    decode_document,
    encode_document,
    gunzip_limited,
    load_bundled_document,
    load_bundled_maps,
    load_map_file,
    read_limited,
    save_map_file,
    table_from_pe,
)
from pe_synth import IMAGE_FILE_MACHINE_AMD64, Export, build_pe, named

#: Modules examined beyond their import library (DLL export tables and public symbols).
BUNDLED = ["comctl32", "mfc140u", "mfc42", "mfc42u", "msvbvm60", "oleaut32", "shlwapi", "ws2_32", "wsock32"]
#: A sample of the modules discovered from the Windows SDK and MFC import libraries.
DISCOVERED = ["wldap32", "msi", "odbc32", "shell32", "mapi32", "winspool", "wininet", "olecli32", "cabinet",
              "user32", "d2d1", "xinput1_4", "mfc140", "mfc140d", "mfc140ud", "mfcm140", "mfcm140u", "mfc100",
              "mfc100u", "mfcm100"]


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


def test_failed_save_leaves_no_temporary_file(tmp_path, monkeypatch):
    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(om.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        save_map_file(tmp_path / "map.json", _document())
    assert list(tmp_path.iterdir()) == []


def test_read_limited(tmp_path):
    path = tmp_path / "blob"
    path.write_bytes(b"x" * 100)
    assert read_limited(path, 100) == b"x" * 100
    with pytest.raises(ParseError, match="larger than 99 bytes"):
        read_limited(path, 99)
    with pytest.raises(OSError):
        read_limited(tmp_path / "missing", 10)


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


# ------------------------------------------------------------------ bundled maps


def test_bundled_modules():
    modules = bundled_modules()
    assert set(BUNDLED) <= set(modules) and set(DISCOVERED) <= set(modules)
    assert len(modules) == 98 and modules == sorted(modules)


def test_bundled_known_answers_ws2_32():
    # Winsock ordinals as listed by ws2_32.lib (import by ordinal) and the Winsock 1.1 specification.
    for arch in ("x86", "x64", "", "arm64"):
        m = load_bundled_maps(arch, ["ws2_32"])
        assert m.lookup("ws2_32", 19) == "send"
        assert m.lookup("ws2_32", 23) == "socket"
        assert [m.lookup("ws2_32", o) for o in (1, 2, 3, 4, 9, 16, 52, 57, 111, 115, 116, 151)] == [
            "accept", "bind", "closesocket", "connect", "htons", "recv", "gethostbyname", "gethostname",
            "WSAGetLastError", "WSAStartup", "WSACleanup", "__WSAFDIsSet"]
        assert m.lookup("ws2_32", 24) is None  # linker-assigned, build specific: not bundled


def test_bundled_known_answers_other_c_libraries():
    m = load_bundled_maps("x86")
    assert m.lookup("wsock32", 23) == "socket" and m.lookup("wsock32", 1107) == "WSARecvEx"
    assert [m.lookup("oleaut32", o) for o in (2, 4, 6, 7, 8, 9, 411)] == [
        "SysAllocString", "SysAllocStringLen", "SysFreeString", "SysStringLen", "VariantInit", "VariantClear",
        "SafeArrayCreateVector"]
    assert [m.lookup("comctl32", o) for o in (17, 236, 328, 410, 411, 412, 413)] == [
        "InitCommonControls", "Str_SetPtrW", "DPA_Create", "SetWindowSubclass", "GetWindowSubclass",
        "RemoveWindowSubclass", "DefSubclassProc"]
    assert m.lookup("shlwapi", 437) == "IsOS"
    assert m.lookup("msvbvm60", 100) == "ThunRTMain" and m.lookup("msvbvm60", 595) == "rtcMsgBox"


def test_bundled_mfc_tables_are_architecture_specific():
    x86 = load_bundled_maps("x86", ["mfc42", "mfc42u", "mfc140u"])
    x64 = load_bundled_maps("x64", ["mfc42", "mfc42u", "mfc140u"])
    assert x86.lookup("mfc42", 1575) == "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"
    assert x86.lookup("mfc42", 4710) == "?OnInitDialog@CDialog@@UAEHXZ"
    assert x86.lookup("mfc140u", 256) == "??$CopyElements@VCOleVariant@@@@YGXPAVCOleVariant@@PBV0@H@Z"
    assert x64.lookup("mfc140u", 256) == "??$CopyElements@VCOleVariant@@@@YAXPEAVCOleVariant@@PEBV0@_J@Z"
    assert len(x86.ordinals("mfc140u")) == 14482 and len(x64.ordinals("mfc140u")) == 14103
    assert load_bundled_maps("", ["mfc42", "mfc42u", "mfc140u"]) == {}
    arm64 = load_bundled_maps("arm64", ["mfc140u", "mfc42"])
    assert len(arm64.ordinals("mfc140u")) == 14103 and arm64.ordinals("mfc42") == {}
    assert arm64.lookup("mfc140u", 256) == x64.lookup("mfc140u", 256)  # arm64 mangles like x64


def test_bundled_mfc_variants():
    x86 = load_bundled_maps("x86", ["mfc140", "mfc140ud", "mfcm140u", "mfc100"])
    assert len(x86.ordinals("mfc140")) == 14396 and len(x86.ordinals("mfc140ud")) == 17074
    assert len(x86.ordinals("mfcm140u")) == 23 and x86.ordinals("mfc100") == {}  # mfc100: x64 DLL only
    x64 = load_bundled_maps("x64", ["mfc100", "mfc100u"])
    assert len(x64.ordinals("mfc100")) == 12732 and len(x64.ordinals("mfc100u")) == 12821
    assert x64.candidate_count() == 455 + 447


def test_bundled_folded_code_candidates():
    x86 = load_bundled_maps("x86", ["mfc42"])
    assert x86.candidate_count() == 346
    (key, names, origin), = x86.candidate_items()[:1]
    assert x86.lookup(*key) is None and 2 <= len(names) <= om.MAX_CANDIDATES and origin == "bundled"


def test_bundled_sdk_modules_cover_their_import_libraries():
    m = load_bundled_maps("x64", ["wldap32", "odbc32", "winspool", "msi", "shell32"])
    assert len(m.ordinals("wldap32")) == 245 and len(m.ordinals("odbc32")) == 155
    assert m.lookup("odbc32", 1) == "SQLAllocConnect" and m.lookup("msi", 7) == "MsiCloseAllHandles"
    assert len(m.ordinals("winspool")) == 42 and len(m.ordinals("shell32")) == 154
    assert load_bundled_maps("x86", ["mapi32"]).module_size("mapi32") == 132
    assert load_bundled_maps("x64", ["mapi32"]).module_size("mapi32") == 113


def test_bundled_documents_are_canonical_and_consistent():
    for module in BUNDLED:
        path = om.DATA_DIR / f"{module}{BUNDLED_SUFFIX}"
        raw = path.read_bytes()
        doc = load_bundled_document(module)
        assert doc.modules() == [module]
        assert encode_document(doc) == gunzip_limited(raw)  # stored in canonical form
        assert all(t.arch in ("any", "x86", "x64", "arm64") and (len(t) or t.candidates) for t in doc.tables)
        if module.startswith("mfc"):
            assert "any" not in [t.arch for t in doc.tables]
    for module in bundled_modules():
        doc = load_bundled_document(module)
        assert doc.modules() == [module] and doc.tables, module


def test_load_bundled_document_unknown_module():
    for module in ("kernel32", "", "..", None):
        with pytest.raises(KeyError):
            load_bundled_document(module)
    # Paths are reduced to their base name, so they can never leave the data directory.
    assert load_bundled_document("../../ws2_32.dll").modules() == ["ws2_32"]


def test_bundled_maps_from_another_directory(tmp_path):
    save_map_file(tmp_path / f"custom{BUNDLED_SUFFIX}",
                  MapDocument.create([MapTable.create("custom", "any", {7: "seven"})]))
    (tmp_path / f"Not Normalised{BUNDLED_SUFFIX}").write_bytes(b"ignored")
    (tmp_path / "readme.txt").write_text("ignored")
    (tmp_path / BUNDLED_SUFFIX).write_bytes(b"ignored")
    assert bundled_modules(tmp_path) == ["custom"]
    assert dict(load_bundled_maps("x86", data_dir=tmp_path)) == {("custom", 7): "seven"}
    assert bundled_modules(tmp_path / "missing") == []


# Opt-in: these read the host's own Windows files (System32/SysWOW64, the installed SDK), whose builds
# differ between machines and CI runners. Set ORDINAL_RESOLVER_REAL_BINARIES=1 to run them.
REAL_BINARIES = pytest.mark.skipif(not os.environ.get("ORDINAL_RESOLVER_REAL_BINARIES"),
                                   reason="opt-in: parses uncontrolled system binaries")


def _windows_file(*parts):
    path = Path(os.environ.get("SystemRoot", r"C:\Windows")).joinpath(*parts)
    if sys.platform != "win32" or not path.is_file():
        pytest.skip(f"{path} not available")
    return path


@REAL_BINARIES
@pytest.mark.parametrize("folder,arch", [("System32", "x64"), ("SysWOW64", "x86")])
@pytest.mark.parametrize("module", ["ws2_32", "wsock32", "oleaut32", "msvbvm60"])
def test_bundled_named_ordinals_agree_with_the_installed_dll(folder, arch, module):
    names = build_from_pe(module, _windows_file(folder, f"{module}.dll").read_bytes())
    bundled = load_bundled_maps(arch, [module])
    shared = [key for key in bundled if key in names]
    assert shared, "no overlap with the installed DLL"
    assert all(bundled[key] == names[key] for key in shared)


@REAL_BINARIES
def test_bundled_maps_match_the_sdk_import_libraries():
    kits = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "Lib"
    versions = sorted(kits.glob("10.*/um/x64/ws2_32.lib")) if kits.is_dir() else []
    if sys.platform != "win32" or not versions:
        pytest.skip("Windows SDK import libraries not available")
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    try:
        from pdbinfo import ordinal_imports
    finally:
        sys.path.pop(0)
    um = versions[-1].parent.parent
    for arch, machine in (("x86", 0x14C), ("x64", 0x8664)):
        bundled = load_bundled_maps(arch)
        for module in ("ws2_32", "wsock32", "oleaut32", "comctl32", "shlwapi"):
            table = ordinal_imports((um / arch / f"{module}.lib").read_bytes()).get(machine, {})
            assert table
            for ordinal, names in table.items():
                assert bundled.lookup(module, ordinal) == names[0], (module, arch, ordinal)


def test_failed_save_survives_a_failing_cleanup(tmp_path, monkeypatch):
    def broken_replace(src, dst):
        raise OSError("disk full")

    def broken_unlink(path):
        raise PermissionError("locked")

    monkeypatch.setattr(om.os, "replace", broken_replace)
    monkeypatch.setattr(om.os, "unlink", broken_unlink)
    with pytest.raises(OSError, match="disk full"):
        save_map_file(tmp_path / "map.json", _document())


def test_bundled_table_sizes_match_the_readme():
    expected = {
        "ws2_32": {"any": 48}, "wsock32": {"any": 74}, "oleaut32": {"any": 398}, "comctl32": {"any": 97},
        "shlwapi": {"any": 461, "x86": 2, "x64": 3}, "msvbvm60": {"any": 635},
        "mfc42": {"x86": 6054, "x64": 6181}, "mfc42u": {"x86": 6079, "x64": 6231},
        "mfc140u": {"x86": 14482, "x64": 14103, "arm64": 14103},
    }
    actual = {m: {t.arch: len(t) for t in load_bundled_document(m).tables} for m in BUNDLED}
    assert actual == expected
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    for module in bundled_modules():
        tables = {t.arch: len(t) for t in load_bundled_document(module).tables}
        counts = " / ".join(f"{n:,}" for n in tables.values())
        assert f"| {module} | {' / '.join(tables)} | {counts} |" in readme, module
    modules = bundled_modules()
    discovered = [m for m in modules if m not in BUNDLED and not m.startswith("mfc")]
    assert f"ships maps\nfor {len(modules)} DLLs" in readme
    assert f"The {len(discovered)} DLLs discovered from the Windows SDK" in readme


def test_provenance_records_the_ordering_rule_check():
    text = (om.DATA_DIR / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "ordering-rule check against the import library: 1957 chosen, 0 wrong" in text
    assert "ordering-rule check against the import library: 1921 chosen, 0 wrong" in text
    for module in BUNDLED:
        assert f"[{module}]" in text
