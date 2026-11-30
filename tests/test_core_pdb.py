"""Naming ordinal-only exports from a program database (core.pdb)."""

import random
import struct
import uuid

import pytest

from ordinal_resolver.core import pdb as pdb_module
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import table_from_export_directory
from ordinal_resolver.core.pdb import (
    CodeView,
    Msf,
    PdbInfo,
    PublicSymbol,
    group_publics,
    name_ordinal_only_exports,
    pdb_matches,
    read_codeview,
    read_pdb,
    read_pdb_publics,
    table_with_pdb,
)
from ordinal_resolver.core.pe_exports import parse_export_directory
from pdb_synth import GUID, build_pdb, public
from pe_synth import TEXT_RVA, Export, build_pe, named

OTHER_GUID = uuid.UUID("00000000-1111-2222-3333-444444444444")


def dll_with_codeview(exports, age=1, guid=GUID, **kwargs):
    return build_pe(exports, dll_name="vendor.dll", codeview=(guid.bytes_le, age, r"d:\build\vendor.pdb"), **kwargs)


def test_read_codeview():
    built = dll_with_codeview([named(1, "a")], age=3)
    codeview = read_codeview(built.data)
    assert codeview == CodeView(r"d:\build\vendor.pdb", GUID, 3)
    assert codeview.pdb_basename == "vendor.pdb"
    assert codeview.signature == GUID.hex.upper() + "3"
    assert read_codeview(build_pe([named(1, "a")]).data) is None  # no debug directory


def test_read_codeview_skips_other_debug_entries():
    built = dll_with_codeview([named(1, "a")])
    blob = bytearray(built.data)
    # The debug directory entry sits right before the RSDS record: Type (offset 12) 2 becomes 4 (misc).
    entry = blob.find(b"RSDS") - 28
    assert struct.unpack_from("<I", blob, entry + 12) == (2,)
    struct.pack_into("<I", blob, entry + 12, 4)
    assert read_codeview(bytes(blob)) is None
    record = bytes(built.data).find(b"RSDS")
    damaged = bytearray(built.data)
    damaged[record:record + 4] = b"NB10"
    assert read_codeview(bytes(damaged)) is None


def test_read_pdb_and_matching():
    data = build_pdb([public("_send@16", 1, 0x10), public("?Foo@@YAXXZ", 2, 0x8, code=False)], age=3, info_age=5)
    info = read_pdb(data)
    assert (info.guid, info.age, info.info_age) == (GUID, 3, 5)
    assert info.publics == (PublicSymbol("_send@16", 0x1010, True), PublicSymbol("?Foo@@YAXXZ", 0x2008, False))
    assert read_pdb_publics(data) == (GUID, list(info.publics))
    assert pdb_matches(CodeView("x.pdb", GUID, 3), info)
    assert pdb_matches(CodeView("x.pdb", GUID, 5), info)  # the info-stream age is accepted too
    assert not pdb_matches(CodeView("x.pdb", GUID, 4), info)
    assert not pdb_matches(CodeView("x.pdb", OTHER_GUID, 3), info)


@pytest.mark.parametrize("flags, is_code", [(0x0, False), (0x1, True), (0x2, True), (0x3, True), (0x4, False)])
def test_read_pdb_code_flags(flags, is_code):
    record = bytearray(public("_f@4", 1, 0x20))
    struct.pack_into("<I", record, 4, flags)  # cvpsfCode (0x1) and cvpsfFunction (0x2) both mark code
    assert read_pdb(build_pdb([bytes(record)])).publics == (PublicSymbol("_f@4", 0x1020, is_code),)


def test_group_publics():
    publics = [PublicSymbol("_A@4", 0x10, True), PublicSymbol("_A@4", 0x10, True), PublicSymbol("_B", 0x10, True)]
    assert group_publics(publics, 0x14C) == {0x10: ["A", "B"]}


def test_name_ordinal_only_exports():
    exports = [named(1, "Exported", rva=TEXT_RVA), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20),
               Export(4, rva=TEXT_RVA + 0x30), Export(5, forwarder="OTHER.Thing"), Export(6, rva=TEXT_RVA + 0x40)]
    directory = parse_export_directory(build_pe(exports).data)
    publics = [PublicSymbol("_Exported@0", TEXT_RVA, True), PublicSymbol("_Unique@4", TEXT_RVA + 0x10, True),
               PublicSymbol("_FoldA", TEXT_RVA + 0x20, True), PublicSymbol("_FoldB", TEXT_RVA + 0x20, True),
               PublicSymbol("_Exported@0", TEXT_RVA + 0x30, True),  # the name of a named export: not counted
               PublicSymbol("_Bad\x01", TEXT_RVA + 0x40, True)]
    names, candidates = name_ordinal_only_exports(directory, publics)
    assert names == {2: "Unique"} and candidates == {3: ("FoldA", "FoldB")}


def test_table_with_pdb():
    exports = [named(1, "Exported"), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20)]
    directory = parse_export_directory(build_pe(exports).data)
    base = table_from_export_directory(directory, "vendor", source="named exports")
    info = PdbInfo(GUID, 1, 1, (PublicSymbol("_Two", TEXT_RVA + 0x10, True), PublicSymbol("_ThreeA", TEXT_RVA + 0x20,
                                                                                            True),
                                PublicSymbol("_ThreeB", TEXT_RVA + 0x20, True)))
    table = table_with_pdb(base, directory, info, "named with vendor.pdb")
    assert table.as_dict() == {1: "Exported", 2: "Two"} and table.candidates == ((3, ("ThreeA", "ThreeB")),)
    assert table.source == "named with vendor.pdb" and table.arch == "x86"
    assert table_with_pdb(base, directory, info).source == "named exports"


@pytest.mark.parametrize("data", [
    b"", b"not a pdb at all" * 8, pdb_module.MSF7_MAGIC + struct.pack("<IIIIII", 1000, 0, 0, 0, 0, 0),
    pdb_module.MSF7_MAGIC + struct.pack("<IIIIII", 512, 1, 3, 4, 0, 99),
])
def test_bad_program_databases(data):
    with pytest.raises(ParseError):
        read_pdb(data)


def test_msf_streams_and_block_checks():
    pdb = build_pdb([public("x", 1, 0)])
    msf = Msf(pdb)
    with pytest.raises(ParseError, match="missing"):
        msf.stream(99)
    with pytest.raises(ParseError, match="block index out of range"):
        msf._gather((10_000,), 4)


def test_low_level_errors_become_parse_errors(monkeypatch):
    def explode(data):
        raise struct.error("boom")

    monkeypatch.setattr(pdb_module, "Msf", explode)
    with pytest.raises(ParseError, match="internal error"):
        read_pdb(b"x")
    assert read_pdb.__name__ == "read_pdb" and "GUID" in read_pdb.__doc__


def test_fuzzed_codeview_and_pdb_raise_only_parse_errors():
    rng = random.Random(11)
    image = dll_with_codeview([named(1, "a"), Export(2)]).data
    database = build_pdb([public(f"_f{i}@4", 1 + i % 2, 4 * i) for i in range(12)])
    for seed, reader in ((image, read_codeview), (database, read_pdb)):
        for _ in range(1500):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 6)):
                position = rng.randrange(len(data))
                if rng.random() < 0.7:
                    data[position] = rng.randrange(256)
                else:
                    struct.pack_into("<I", data, position - position % 4,
                                     rng.choice([0, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF, rng.getrandbits(32)]))
            try:
                reader(bytes(data))
            except ParseError:
                pass


def test_nil_streams_and_stream_count_cap(monkeypatch):
    from pdb_synth import build_msf

    msf = Msf(build_msf([b"abc", b"", b"xyz"], nil_streams=(1,)))
    assert msf.stream(1) == b"" and msf.stream(2) == b"xyz"
    monkeypatch.setattr(pdb_module, "MAX_STREAMS", 2)
    with pytest.raises(ParseError, match="too many MSF streams"):
        Msf(build_msf([b"a", b"b", b"c"]))


def test_codeview_needs_a_debug_data_directory():
    built = dll_with_codeview([named(1, "a")])
    data = bytearray(built.data)
    struct.pack_into("<I", data, built.offsets["rva_count"], 6)  # only six data directories
    assert read_codeview(bytes(data)) is None
