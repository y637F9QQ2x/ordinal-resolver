"""The developer-side readers in tools/pdbinfo.py (used to build and to check the bundled maps)."""

import random
import struct
import sys
from pathlib import Path

import pytest

from ordinal_resolver.core.errors import ParseError
from pdb_synth import GUID, archive, build_msf, build_pdb, member, public, short_import
from pe_synth import build_pe, named

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
try:
    import pdbinfo
finally:
    sys.path.pop(0)


def test_ordinal_imports_from_a_synthetic_import_library():
    lib = archive(
        member(b"/", b"\0" * 4),  # first linker member (ignored)
        member(b"ws2_32.dll/", short_import(0x14C, "_send@16", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(0x14C, "_socket@12", "WS2_32.dll", 23, 0)),
        member(b"ws2_32.dll/", short_import(0x14C, "_getaddrinfo@16", "WS2_32.dll", 7, 3)),  # by name: skipped
        member(b"ws2_32.dll/", short_import(0x8664, "send", "WS2_32.dll", 19, 0)),
        member(b"mfc.dll/", short_import(0x14C, "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z", "MFC42.DLL", 1575, 0)),
        member(b"x.dll/", short_import(0x14C, "_send@16", "WS2_32.dll", 19, 0)),  # duplicate kept once
        member(b"obj.o/", b"\x4c\x01" + b"\0" * 19),  # a regular COFF object: ignored
    )
    assert pdbinfo.ordinal_imports(lib) == {
        0x14C: {19: ["send"], 23: ["socket"], 1575: ["?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"]},
        0x8664: {19: ["send"]},
    }
    entries = list(pdbinfo.iter_import_library(lib))
    assert [e.name_type for e in entries] == [0, 0, 3, 0, 0, 0]
    assert entries[2].symbol == "_getaddrinfo@16" and entries[2].dll == "WS2_32.dll"


def test_import_library_errors():
    with pytest.raises(ParseError, match="not a COFF archive"):
        list(pdbinfo.iter_import_library(b"MZ" + b"\0" * 80))
    broken = archive(member(b"a/", b"xx"))[:-2]  # body shorter than the declared size
    with pytest.raises(ParseError):
        list(pdbinfo.iter_import_library(broken))
    bad_header = bytearray(archive(member(b"a/", b"xx")))
    bad_header[8 + 58:8 + 60] = b"!!"
    with pytest.raises(ParseError, match="bad archive member header"):
        list(pdbinfo.iter_import_library(bytes(bad_header)))


@pytest.mark.parametrize("name,machine,expected", [
    ("_send@16", 0x14C, "send"),
    ("_strlen", 0x14C, "strlen"),
    ("@FastCall@8", 0x14C, "FastCall"),
    ("@notfast", 0x14C, "@notfast"),
    ("?Foo@@YAXXZ", 0x14C, "?Foo@@YAXXZ"),
    ("?Foo@@YAXXZ", 0x8664, "?Foo@@YAXXZ"),
    ("plain", 0x14C, "plain"),
    ("_x64_keeps_underscore", 0x8664, "_x64_keeps_underscore"),
    ("Vector@@16", 0x8664, "Vector"),
    ("name@notdigits", 0x8664, "name@notdigits"),
])
def test_undecorate_c_name(name, machine, expected):
    assert pdbinfo.undecorate_c_name(name, machine) == expected


def test_group_publics():
    publics = [pdbinfo.PublicSymbol("_A@4", 0x10, True), pdbinfo.PublicSymbol("_A@4", 0x10, True),
               pdbinfo.PublicSymbol("_B", 0x10, True), pdbinfo.PublicSymbol("_C@0", 0x20, False)]
    assert pdbinfo.group_publics(publics, 0x14C) == {0x10: ["A", "B"], 0x20: ["C"]}


def test_codeview_and_version_absent_in_synthetic_images():
    data = build_pe([named(1, "x")]).data
    assert pdbinfo.read_codeview(data) is None and pdbinfo.read_file_version(data) is None


def test_msf_reader_rejects_other_files():
    with pytest.raises(ParseError, match="not an MSF 7.00"):
        pdbinfo.Msf(b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0" + b"\0" * 64)
    with pytest.raises(ParseError):
        pdbinfo.Msf(pdbinfo.MSF7_MAGIC + struct.pack("<IIIIII", 1000, 0, 0, 0, 0, 0))


# ------------------------------------------------------------------ synthetic program databases


def test_pdb_publics_round_trip():
    pdb = build_pdb([public("_send@16", 1, 0x10), public("?Foo@@YAXXZ", 2, 0x8, code=False),
                     public("outside", 7, 0)])
    guid, publics = pdbinfo.read_pdb_publics(pdb)
    assert guid == GUID
    assert publics == [pdbinfo.PublicSymbol("_send@16", 0x1010, True), pdbinfo.PublicSymbol("?Foo@@YAXXZ", 0x2008, False)]
    assert pdbinfo.group_publics(publics, 0x14C) == {0x1010: ["send"], 0x2008: ["?Foo@@YAXXZ"]}


def test_pdb_publics_with_omap_translation():
    # Symbols use the pre-optimisation layout; OMAP maps 0x5000.. to 0x1000.. and drops 0x6000..
    pdb = build_pdb([public("moved", 1, 0x20), public("dropped", 2, 0x0)], omap=[(0x5000, 0x1000), (0x6000, 0)],
                    original_sections=(0x5000, 0x6000))
    _guid, publics = pdbinfo.read_pdb_publics(pdb)
    assert publics == [pdbinfo.PublicSymbol("moved", 0x1020, True)]


def test_msf_streams():
    msf = pdbinfo.Msf(build_msf([b"a" * 700, b"", b"xyz"]))
    assert msf.stream(0) == b"a" * 700 and msf.stream(1) == b"" and msf.stream(2) == b"xyz"
    with pytest.raises(ParseError, match="stream 3 missing"):
        msf.stream(3)


def test_fuzz_pdb_reader():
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
            pdbinfo.read_pdb_publics(bytes(data))
        except ParseError:
            pass


def test_fuzz_import_library_reader():
    rng = random.Random(42)
    seed = archive(*(member(f"m{i}.dll/".encode(), short_import(0x14C, f"_f{i}@4", "M.dll", i, i % 4))
                     for i in range(12)))
    for _ in range(2000):
        data = bytearray(seed)
        for _ in range(rng.randint(1, 5)):
            position = rng.randrange(len(data))
            choice = rng.random()
            if choice < 0.6:
                data[position] = rng.choice([0, 0x20, 0x30, 0x39, 0x60, 0x0A, 0xFF, rng.randrange(256)])
            elif choice < 0.8:
                del data[position:position + rng.randint(1, 30)]
            else:
                data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 10)))
        try:
            result = pdbinfo.ordinal_imports(bytes(data))
        except ParseError:
            continue
        assert all(isinstance(o, int) and names for table in result.values() for o, names in table.items())
