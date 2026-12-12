"""Naming ordinal-only exports from a program database (core.pdb)."""

import random
import struct
import tracemalloc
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
from pdb_synth import GUID, build_msf, build_pdb, public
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


def test_read_codeview_reads_only_a_path_sized_name():
    built = dll_with_codeview([named(1, "a")])
    data = bytearray(built.data)
    record = data.find(b"RSDS")
    data[record + 24:] = b"A" * (len(data) - record - 24)  # the name never ends
    data += b"A" * (8 * 1024 * 1024)
    struct.pack_into("<I", data, record - 28 + 16, 8 * 1024 * 1024)  # SizeOfData: 8 MiB
    data = bytes(data)
    tracemalloc.start()
    try:
        codeview = read_codeview(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert codeview is not None and codeview.guid == GUID
    assert len(codeview.pdb_name) <= 4097 and set(codeview.pdb_name) == {"A"}
    assert peak < 1024 * 1024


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


def test_many_publics_at_one_address_stay_linear(monkeypatch):
    publics = [PublicSymbol(f"_f{i}", TEXT_RVA, True) for i in range(50_000)]
    assert group_publics(publics, 0x14C) == {TEXT_RVA: [f"f{i}" for i in range(50_000)]}
    directory = parse_export_directory(build_pe([Export(i, rva=TEXT_RVA) for i in range(1, 1001)]).data)
    calls = []
    original = pdb_module.is_valid_symbol_name

    def counting(name):
        calls.append(name)
        return original(name)

    monkeypatch.setattr(pdb_module, "is_valid_symbol_name", counting)
    names, candidates = name_ordinal_only_exports(directory, publics)
    assert names == {} and candidates == {}  # 50,000 names fit neither a name nor a candidate list
    assert len(calls) <= (pdb_module.MAX_CANDIDATES + 1) + 50_000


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


def test_repeated_msf_blocks_are_rejected():
    # A 12 KiB file whose stream directory names block 1 1024 times would expand to 4 MiB (and much more
    # with larger counts); a block may appear only once per stream.
    block_size = 4096
    superblock = (pdb_module.MSF7_MAGIC + struct.pack("<IIIIII", block_size, 1, 3, 1024 * block_size, 0, 2))
    data = superblock.ljust(block_size, b"\0") + bytes(block_size) + struct.pack("<1024I", *([1] * 1024))
    tracemalloc.start()
    try:
        with pytest.raises(ParseError, match="used twice"):
            Msf(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 * len(data) + (1 << 20)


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
    # Length fields worth inflating: the RSDS record size in the debug directory entry; the MSF block
    # count, stream directory size and block map index in the superblock, and the first directory words.
    debug_entry = image.find(b"RSDS") - 28
    block_size = struct.unpack_from("<I", database, 32)[0]
    block_map = struct.unpack_from("<I", database, 52)[0]
    first_directory_block = struct.unpack_from("<I", database, block_map * block_size)[0]
    directory = first_directory_block * block_size
    fields = {
        read_codeview: [debug_entry + 16, debug_entry + 24],
        read_pdb: [40, 44, 52, block_map * block_size, directory, directory + 4, directory + 8, directory + 16],
    }
    for seed, reader in ((image, read_codeview), (database, read_pdb)):
        for _ in range(2000):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 6)):
                if rng.random() < 0.2:
                    struct.pack_into("<I", data, rng.choice(fields[reader]),
                                     rng.choice([0, 1, 0xFFFF, 0x10000, 0x7FFFFFFF, 0xFFFFFFFF, rng.getrandbits(32)]))
                    continue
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


# ------------------------------------------------------------------ public symbols and the MSF container


def test_group_publics_per_address_in_symbol_order():
    publics = [PublicSymbol("_A@4", 0x10, True), PublicSymbol("_A@4", 0x10, True),
               PublicSymbol("_B", 0x10, True), PublicSymbol("_C@0", 0x20, False)]
    assert group_publics(publics, 0x14C) == {0x10: ["A", "B"], 0x20: ["C"]}


def test_synthetic_images_have_no_codeview_record():
    assert read_codeview(build_pe([named(1, "x")]).data) is None


def test_msf_reader_rejects_other_files():
    with pytest.raises(ParseError, match="not an MSF 7.00"):
        Msf(b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0" + b"\0" * 64)
    with pytest.raises(ParseError):
        Msf(pdb_module.MSF7_MAGIC + struct.pack("<IIIIII", 1000, 0, 0, 0, 0, 0))


def test_pdb_publics_round_trip():
    pdb = build_pdb([public("_send@16", 1, 0x10), public("?Foo@@YAXXZ", 2, 0x8, code=False),
                     public("outside", 7, 0)])
    guid, publics = read_pdb_publics(pdb)
    assert guid == GUID
    assert publics == [PublicSymbol("_send@16", 0x1010, True), PublicSymbol("?Foo@@YAXXZ", 0x2008, False)]
    assert group_publics(publics, 0x14C) == {0x1010: ["send"], 0x2008: ["?Foo@@YAXXZ"]}


def test_pdb_publics_with_omap_translation():
    # Symbols use the pre-optimisation layout; OMAP maps 0x5000.. to 0x1000.. and drops 0x6000..
    pdb = build_pdb([public("moved", 1, 0x20), public("dropped", 2, 0x0)], omap=[(0x5000, 0x1000), (0x6000, 0)],
                    original_sections=(0x5000, 0x6000))
    _guid, publics = read_pdb_publics(pdb)
    assert publics == [PublicSymbol("moved", 0x1020, True)]


def test_msf_streams():
    msf = Msf(build_msf([b"a" * 700, b"", b"xyz"]))
    assert msf.stream(0) == b"a" * 700 and msf.stream(1) == b"" and msf.stream(2) == b"xyz"
    with pytest.raises(ParseError, match="stream 3 missing"):
        msf.stream(3)


def test_fuzzed_pdb_publics_raise_only_parse_errors():
    rng = random.Random(42)
    seeds = [build_pdb([public(f"_f{i}@4", 1 + i % 2, 4 * i) for i in range(20)]),
             build_pdb([public("m", 1, 0x20)], omap=[(0x5000, 0x1000)], original_sections=(0x5000,))]
    for _ in range(2000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(len(data))
            if rng.random() < 0.6:
                data[position] = rng.randrange(256)
            elif rng.random() < 0.5:
                struct.pack_into("<I", data, position - position % 4, rng.choice([0, 1, 0xFFFF, 0x7FFFFFFF,
                                                                                    0xFFFFFFFF, rng.getrandbits(32)]))
            else:
                data = data[:position]
                break
        try:
            read_pdb_publics(bytes(data))
        except ParseError:
            pass
