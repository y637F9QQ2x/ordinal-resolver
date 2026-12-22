"""Naming ordinal-only exports from a program database (core.pdb)."""

import os
import random
import struct
import time
import tracemalloc
import uuid

import pytest

from ordinal_resolver.core import pdb as pdb_module
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import MAX_CANDIDATES, MapTable, table_from_export_directory
from ordinal_resolver.core.pdb import (
    S_PUB32,
    CodeView,
    Msf,
    PdbInfo,
    PublicSymbol,
    group_publics,
    name_ordinal_only_exports,
    pdb_matches,
    read_codeview,
    read_pdb,
    read_pdb_identity,
    read_pdb_publics,
    table_with_pdb,
)
from ordinal_resolver.core.pe_exports import parse_export_directory
from pdb_synth import GUID, MSF7_MAGIC, build_msf, build_pdb, public, section_headers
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


def test_exports_above_ordinal_65535_are_not_named_from_the_pdb():
    # Base 0xFFFF puts the second export at 0x10000: a map with it would be rejected as a whole on load.
    exports = [named(0xFFFF, "Named"), Export(0x10000, rva=TEXT_RVA + 0x10)]
    directory = parse_export_directory(build_pe(exports, base=0xFFFF).data)
    info = PdbInfo(GUID, 1, 1, (PublicSymbol("_Two@0", TEXT_RVA + 0x10, True),))
    assert name_ordinal_only_exports(directory, list(info.publics)) == ({}, {})
    table = table_with_pdb(table_from_export_directory(directory, "vendor"), directory, info)
    assert table.as_dict() == {0xFFFF: "Named"}
    assert len(MapTable.create(table.module, table.arch, table.as_dict())) == 1  # passes validation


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
    # The identity reader also gets the DBI header's substream sizes (the debug header's offset and size).
    dbi = Msf(database)._block_list(3, 0, 1)[0] * block_size
    fields[read_pdb_identity] = fields[read_pdb] + [dbi + offset for offset in range(24, 56, 4)]
    for seed, reader in ((image, read_codeview), (database, read_pdb), (database, read_pdb_identity)):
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


# ------------------------------------------------------------------ hostile program databases: bounded work

BIG = 4 * 1024 * 1024
END = struct.pack("<HH", 2, 0x0006)


def _info(age=1, guid=GUID):
    return struct.pack("<III", 20000404, 0, age) + guid.bytes_le


def _slots(section_headers_stream=4, omap=0xFFFF, original=0xFFFF):
    slots = [0xFFFF] * 11
    slots[4], slots[5], slots[10] = omap, section_headers_stream, original
    return slots


def _dbi(slots, debug_header_size=None, age=1, symbol_records=5):
    debug = struct.pack("<11H", *slots)
    if debug_header_size is not None:
        debug = debug.ljust(debug_header_size, b"\xff")
    header = bytearray(64)
    struct.pack_into("<iII", header, 0, -1, 19990903, age)
    struct.pack_into("<H", header, 20, symbol_records)
    struct.pack_into("<i", header, 48, len(debug))
    return bytes(header) + debug


def _database(records, dbi=None, extra=(), block_size=4096):
    """Streams 0-5 as build_pdb lays them out (sections in 4, symbol records in 5), then ``extra``."""
    streams = [b"", _info(), b"", dbi or _dbi(_slots()), section_headers(0x1000, 0x2000), records, *extra]
    return build_msf(streams, block_size=block_size)


def _peak(function, *args, **kwargs):
    """(the result, or the ParseError raised, and the peak of traced memory) of one call."""
    tracemalloc.start()
    try:
        try:
            result = function(*args, **kwargs)
        except ParseError as exc:
            result = exc
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_a_huge_dbi_debug_header_is_not_read_whole():
    # Only its first 11 stream indexes are used; reading all 4 MiB of it took about 26 times its size.
    data = _database(public("_f@4", 1, 0x10) + END, dbi=_dbi(_slots(), debug_header_size=BIG))
    info, peak = _peak(read_pdb, data)
    assert info.publics == (PublicSymbol("_f@4", 0x1010, True),)
    assert peak < 3 * len(data) + (1 << 20)
    assert read_pdb_identity(data) == (GUID, 1, 1)


def test_overlapping_public_records_make_no_publics():
    # 4-byte S_PUB32 records whose fields and names would be read from the records after them.
    # Reading them made one public per 4 bytes (about 48 times the input in memory).
    data = _database(b"\x02\x00\x0e\x11" * (BIG // 4))
    began = time.perf_counter()
    assert read_pdb(data).publics == ()
    elapsed = time.perf_counter() - began
    if os.environ.get("ORDINAL_RESOLVER_PERF"):  # clock budgets are opt-in: shared CI runners vary too much
        assert elapsed < 30  # catches an algorithmic regression only, not a benchmark
    smaller = _database(b"\x02\x00\x0e\x11" * (BIG // 64))  # tracing every allocation slows the loop down
    info, peak = _peak(read_pdb, smaller)
    assert info.publics == () and peak < 3 * len(smaller) + (1 << 20)


def test_public_records_are_read_inside_their_own_bounds():
    good = public("_good", 1, 0x10)
    no_room = struct.pack("<HHIIH", 12, S_PUB32, 1, 0x20, 1)  # flags, offset and segment, but no name
    assert read_pdb(_database(good + no_room + END)).publics == (PublicSymbol("_good", 0x1010, True),)
    cut = struct.pack("<HHIIH", 40, S_PUB32, 1, 0x30, 1) + b"late\0"  # longer than the stream
    assert read_pdb(_database(good + cut)).publics == (PublicSymbol("_good", 0x1010, True),)
    # A name whose NUL lies in the next record is not read across the record boundary.
    unterminated = struct.pack("<HHIIH", 14, S_PUB32, 1, 0x40, 1) + b"ab"
    with pytest.raises(ParseError, match="public name"):
        read_pdb(_database(good + unterminated + END))


def test_a_malformed_symbol_record_marks_the_read_as_truncated():
    good = public("_good", 1, 0x10)
    later = public("_later", 1, 0x20)
    complete = read_pdb(_database(good + later + END))
    assert complete.truncated_at is None and len(complete.publics) == 2
    # A record shorter than its kind field, and one running past the stream, both end the read there.
    past_the_end = struct.pack("<HHIIH", 400, S_PUB32, 1, 0x30, 1) + b"late\0"
    for records in (good + struct.pack("<HH", 1, S_PUB32) + later + END, good + past_the_end + later + END):
        info = read_pdb(_database(records))
        assert info.publics == (PublicSymbol("_good", 0x1010, True),)
        assert info.truncated_at == len(good)
    assert PdbInfo(GUID, 1, 1, ()).truncated_at is None  # the identity-only form needs no value


def test_ordinals_with_too_many_folded_symbols_are_reported():
    built = build_pe([named(1, "Named"), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20)])
    directory = parse_export_directory(built.data)
    many = [PublicSymbol(f"f{i}", TEXT_RVA + 0x10, True) for i in range(MAX_CANDIDATES + 5)]
    few = [PublicSymbol("a", TEXT_RVA + 0x20, True), PublicSymbol("b", TEXT_RVA + 0x20, True)]
    over_cap = {}
    names, candidates = name_ordinal_only_exports(directory, many + few, over_cap)
    assert names == {} and candidates == {3: ("a", "b")}
    assert over_cap == {2: MAX_CANDIDATES + 1}  # collection stops one past the cap: "at least 65"
    assert name_ordinal_only_exports(directory, many + few) == (names, candidates)  # the argument is optional
    info = PdbInfo(GUID, 1, 1, tuple(many + few))
    table = table_from_export_directory(directory, "vendor")
    over_cap = {}
    extended = table_with_pdb(table, directory, info, over_cap=over_cap)
    assert over_cap == {2: MAX_CANDIDATES + 1} and 2 not in extended.as_dict()
    assert dict(extended.candidates) == {3: ("a", "b")}


def test_the_number_of_publics_is_capped(monkeypatch):
    data = build_pdb([public(f"_f{i}", 1, 4 * i) for i in range(20)])
    assert len(read_pdb(data).publics) == 20
    monkeypatch.setattr(pdb_module, "MAX_PUBLICS", 10)
    with pytest.raises(ParseError, match="too many public symbols"):
        read_pdb(data)
    monkeypatch.setattr(pdb_module, "MAX_PUBLICS", 20)
    assert len(read_pdb(data).publics) == 20


def test_a_large_omap_table_is_kept_compact(monkeypatch):
    count = BIG // 8
    pairs = struct.pack(f"<{2 * count}I", *[v for i in range(count) for v in (0x5000 + 16 * i, 0x1000 + 16 * i)])
    data = _database(public("moved", 1, 0x20) + END, dbi=_dbi(_slots(omap=6, original=7)),
                     extra=(pairs, section_headers(0x5000)))
    info, peak = _peak(read_pdb, data)
    assert info.publics == (PublicSymbol("moved", 0x1020, True),)
    assert peak < 3 * len(data) + (1 << 20)
    monkeypatch.setattr(pdb_module, "MAX_OMAP_ENTRIES", count - 1)
    with pytest.raises(ParseError, match="OMAP table"):
        read_pdb(data)


def _msf_with_directory(directory, block_size=4096):
    """An MSF file holding only ``directory`` (its block list from block 3 on, then the directory)."""
    directory_blocks = -(-len(directory) // block_size)
    map_blocks = -(-4 * directory_blocks // block_size)
    first = 3 + map_blocks
    block_map = struct.pack(f"<{directory_blocks}I", *range(first, first + directory_blocks))
    superblock = MSF7_MAGIC + struct.pack("<IIIIII", block_size, 1, first + directory_blocks, len(directory), 0, 3)
    return (superblock.ljust(block_size, b"\0") + bytes(2 * block_size)
            + block_map.ljust(map_blocks * block_size, b"\0") + directory.ljust(directory_blocks * block_size, b"\0"))


def test_stream_block_lists_are_decoded_only_when_a_stream_is_read():
    # 1,024 streams of 4 MiB whose 1,048,576 block numbers are all out of range: opening the file must not
    # turn them into Python ints, and only reading a stream finds the bad blocks.
    streams = 1024
    directory = (struct.pack("<I", streams) + struct.pack("<I", BIG) * streams
                 + struct.pack("<I", 0xFFFFFFF0) * (streams * (BIG // 4096)))
    data = _msf_with_directory(directory)
    msf, peak = _peak(Msf, data)
    assert isinstance(msf, Msf), msf
    assert peak < 3 * len(data) + (1 << 20)
    assert msf.stream_size(5) == BIG
    with pytest.raises(ParseError, match="block index out of range"):
        msf.stream(5)
    with pytest.raises(ParseError, match="block index out of range"):
        msf.read_range(5, 100, 10)


def test_sizes_larger_than_the_file_are_rejected_without_large_allocations():
    data = bytearray(build_msf([b"abc", b"xyz"], block_size=4096))
    struct.pack_into("<I", data, 44, 0x7FFFFFFF)  # the stream directory claims 2 GiB
    result, peak = _peak(Msf, bytes(data))
    assert isinstance(result, ParseError) and peak < 4 * len(data) + (1 << 20)
    data = _msf_with_directory(struct.pack("<II", 1, 0xFFFFFFF0))  # one stream of almost 4 GiB
    result, peak = _peak(Msf, data)
    assert isinstance(result, ParseError) and "-byte file" in str(result)
    assert peak < 4 * len(data) + (1 << 20)
    with pytest.raises(ParseError, match="truncated stream blocks"):
        Msf(_msf_with_directory(struct.pack("<II", 1, 4096)))  # the stream's block list is missing


def test_read_range_gathers_only_the_blocks_it_needs():
    payload = bytes(range(256)) * 8  # 2,048 bytes in four 512-byte blocks
    msf = Msf(build_msf([b"", payload], block_size=512))
    assert msf.read_range(1, 500, 30) == payload[500:530]
    assert msf.read_range(1, 0, len(payload)) == payload == msf.stream(1)
    assert msf.read_range(1, 2048, 0) == b""
    for offset, size in ((-1, 4), (0, -1), (2040, 9), (2049, 0)):
        with pytest.raises(ParseError, match="truncated"):
            msf.read_range(1, offset, size)
    for index in (2, -1):
        with pytest.raises(ParseError, match="missing"):
            msf.read_range(index, 0, 1)


@pytest.mark.parametrize("offset,value,message", [
    (48, -2, "negative DBI optional debug header size"),
    (48, 1000, "truncated DBI optional debug header"),
    (24, -1000, "truncated DBI optional debug header"),
])
def test_bad_dbi_debug_header_bounds(offset, value, message):
    dbi = bytearray(_dbi(_slots()))
    struct.pack_into("<i", dbi, offset, value)
    data = _database(END, dbi=bytes(dbi))
    for reader in (read_pdb, read_pdb_identity):
        with pytest.raises(ParseError, match=message):
            reader(data)


def test_short_info_and_dbi_headers_are_rejected():
    with pytest.raises(ParseError, match="PDB info stream"):
        read_pdb_identity(build_msf([b"", _info()[:27], b"", _dbi(_slots())]))
    with pytest.raises(ParseError, match="DBI header"):
        read_pdb_identity(build_msf([b"", _info(), b"", _dbi(_slots())[:63]]))


def test_section_headers_beyond_the_segment_range_are_not_read(monkeypatch):
    data = build_pdb([public("one", 1, 0), public("two", 2, 0)])
    assert [p.name for p in read_pdb(data).publics] == ["one", "two"]
    monkeypatch.setattr(pdb_module, "_MAX_SECTION_BYTES", 40)  # one section header
    assert [p.name for p in read_pdb(data).publics] == ["one"]


def test_reading_publics_can_be_cancelled(monkeypatch):
    data = build_pdb([public(f"_f{i}", 1, 4 * i) for i in range(5)])
    with pytest.raises(ParseError, match="cancelled"):
        read_pdb(data, should_stop=lambda: True)
    calls = []

    def later():
        calls.append(None)
        return len(calls) > 1

    monkeypatch.setattr(pdb_module, "_STOP_INTERVAL", 2)  # polled within the record loop too
    with pytest.raises(ParseError, match="cancelled"):
        read_pdb(data, should_stop=later)
    assert len(calls) == 2
    assert len(read_pdb(data, should_stop=lambda: False).publics) == 5


def test_fuzzed_stream_ranges_and_identities_raise_only_parse_errors():
    rng = random.Random(23)
    database = build_pdb([public(f"_f{i}@4", 1 + i % 2, 4 * i) for i in range(12)], omap=[(0x5000, 0x1000)],
                         original_sections=(0x5000, 0x6000))
    msf = Msf(database)
    block_size = msf.block_size
    block_map = struct.unpack_from("<I", database, 52)[0]
    directory = struct.unpack_from("<I", database, block_map * block_size)[0] * block_size
    stream_count = struct.unpack_from("<I", database, directory)[0]
    dbi = msf._block_list(3, 0, 1)[0] * block_size
    # Inflatable fields: superblock sizes, every stream size, the DBI substream sizes and the debug header size.
    fields = ([40, 44, 52] + [directory + 4 + 4 * i for i in range(stream_count)]
              + [dbi + offset for offset in range(24, 56, 4)])
    values = [0, 1, 22, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF]
    for _ in range(2000):
        data = bytearray(database)
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.6:
                struct.pack_into("<I", data, rng.choice(fields), rng.choice(values + [rng.getrandbits(32)]))
            else:
                data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            read_pdb_identity(bytes(data))
        except ParseError:
            pass
        try:
            mutated = Msf(bytes(data))
        except ParseError:
            continue
        for _ in range(4):
            index = rng.randrange(stream_count + 2)
            offset = rng.choice([0, 1, 22, 64, 511, 512, rng.getrandbits(16), rng.getrandbits(32)])
            size = rng.choice([0, 1, 22, 64, 512, 4096, rng.getrandbits(16), rng.getrandbits(32)])
            try:
                mutated.read_range(index, offset, size)
            except ParseError:
                pass
