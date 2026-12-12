"""Import directory parsing: which IAT slots import by ordinal (synthetic images and real Windows files)."""

import os
import random
import struct
import sys

import pytest

from ordinal_resolver.core import pe_imports
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.pe_imports import ImportThunk, parse_import_table
from pe_synth import IMPORTS_RVA, Slot, build_importer, build_pe, rva_to_file_offset

SYSTEM_ROOT = os.environ.get("SystemRoot", "")  # set on every Windows host; the opt-in tests skip without it


def thunks(data, **kwargs):
    return [(t.module, t.iat_rva, t.ordinal, t.delayed) for t in parse_import_table(data, **kwargs).thunks]


# ------------------------------------------------------------------ normal imports


@pytest.mark.parametrize("pe32_plus", [False, True])
def test_imports_by_ordinal_and_by_name(pe32_plus):
    built = build_importer([Slot("WS2_32.dll", 0x3000, 23), Slot("KERNEL32.dll", 0x3100, None, "CreateFileW", 0x89),
                            Slot("WS2_32.dll", 0x3010, 0xFFFF)], pe32_plus=pe32_plus)
    table = parse_import_table(built.data)
    assert table.thunk_size == (8 if pe32_plus else 4) and table.warnings == ()
    assert table.image_base == (0x140000000 if pe32_plus else 0x400000)
    assert thunks(built.data) == [("WS2_32.dll", 0x3000, 23, False), ("KERNEL32.dll", 0x3100, None, False),
                                  ("WS2_32.dll", 0x3010, 0xFFFF, False)]
    assert table.by_rva()[0x3000] == ImportThunk("WS2_32.dll", 0x3000, 23)


def test_bound_images_are_read_from_the_lookup_table():
    # A bound image stores resolved addresses in the IAT on disk; only the lookup table says "by ordinal".
    built = build_importer([Slot("WS2_32.dll", 0x3000, 115)], pe32_plus=True, bound_iat=True)
    raw_iat = struct.unpack_from("<Q", built.data, rva_to_file_offset(0x3000))[0]
    assert raw_iat == 0x7FF00000
    assert thunks(built.data) == [("WS2_32.dll", 0x3000, 115, False)]


def test_images_without_a_lookup_table_walk_the_iat():
    built = build_importer([Slot("WS2_32.dll", 0x3000, 23), Slot("WS2_32.dll", 0x3004, 24)], no_lookup_table=True)
    # Both descriptors point into the same IAT run; the first walks both slots, the slot map keeps one each.
    assert parse_import_table(built.data).by_rva() == {0x3000: ImportThunk("WS2_32.dll", 0x3000, 23),
                                                       0x3004: ImportThunk("WS2_32.dll", 0x3004, 24)}


def test_first_descriptor_wins_for_a_shared_slot():
    table = pe_imports.ImportTable(0x14C, 0x400000, 4, (ImportThunk("A.dll", 0x10, 1), ImportThunk("B.dll", 0x10, 2)))
    assert table.by_rva() == {0x10: ImportThunk("A.dll", 0x10, 1)}


def test_image_layout():
    built = build_importer([Slot("WS2_32.dll", 0x3000, 23), Slot("X.dll", 0x3200, 7, delayed=True)])
    image = bytearray(0x8000)
    image[:0x200] = built.data[:0x200]
    image[0x1000:] = built.data[0x200:0x200 + 0x7000]
    assert thunks(bytes(image), layout="image") == thunks(built.data) == [
        ("WS2_32.dll", 0x3000, 23, False), ("X.dll", 0x3200, 7, True)]
    with pytest.raises(ValueError, match="layout"):
        parse_import_table(built.data, layout="mapped")


# ------------------------------------------------------------------ delay-load imports


def test_delay_load_imports():
    built = build_importer([Slot("OLEAUT32.dll", 0x3200, 6, delayed=True),
                            Slot("SHLWAPI.dll", 0x3208, None, "PathFileExistsW", delayed=True)], pe32_plus=True)
    assert thunks(built.data) == [("OLEAUT32.dll", 0x3200, 6, True), ("SHLWAPI.dll", 0x3208, None, True)]


def test_old_style_delay_load_descriptors_hold_virtual_addresses():
    built = build_importer([Slot("OLEAUT32.dll", 0x3200, 6, delayed=True)], old_style_delay=True)
    assert thunks(built.data) == [("OLEAUT32.dll", 0x3200, 6, True)]


def test_damaged_delay_load_descriptors_are_skipped():
    built = build_importer([Slot("A.dll", 0x3200, 6, delayed=True), Slot("B.dll", 0x3204, 7, delayed=True)])
    blob = bytearray(built.data)
    first = rva_to_file_offset(built.offsets["delay_descriptors"])
    struct.pack_into("<I", blob, first, 0)  # attributes 0: the RVAs now read as (too small) virtual addresses
    table = parse_import_table(bytes(blob))
    assert [(t.module, t.ordinal) for t in table.thunks] == [("B.dll", 7)]
    assert table.warnings == ("delay-load descriptor 0: old-style descriptor address below the image base",)
    struct.pack_into("<I", blob, first, 1)
    struct.pack_into("<I", blob, first + 16, 0)  # no name table
    assert "delay-load IAT or name table missing" in parse_import_table(bytes(blob)).warnings[0]


# ------------------------------------------------------------------ damaged import tables


def test_reserved_bits_in_an_ordinal_thunk_skip_the_entry():
    built = build_importer([Slot("WS2_32.dll", 0x3000, 23)])
    blob = bytearray(built.data)
    lookup = _lookup_table(built)
    struct.pack_into("<I", blob, lookup, 0x80010017)
    table = parse_import_table(bytes(blob))
    assert table.thunks == () and table.warnings == (
        "WS2_32.dll: entry 0: ordinal thunk 0x80010017 has reserved bits set",)


def test_descriptors_without_a_usable_name_are_skipped():
    built = build_importer([Slot("A.dll", 0x3000, 1), Slot("B.dll", 0x3004, 2), Slot("C.dll", 0x3008, 3)])
    blob = bytearray(built.data)
    descriptors = rva_to_file_offset(built.offsets["import_descriptors"])
    struct.pack_into("<I", blob, descriptors + 12, 0)  # A: no name
    name_b = struct.unpack_from("<I", blob, descriptors + 20 + 12)[0]
    blob[rva_to_file_offset(name_b)] = 0  # B: empty name
    table = parse_import_table(bytes(blob))
    assert [t.module for t in table.thunks] == ["C.dll"]
    assert table.warnings == ("import descriptor 0: no imported DLL name",
                              "import descriptor 1: empty imported DLL name")


def test_a_lookup_table_outside_the_image_skips_the_descriptor():
    built = build_importer([Slot("A.dll", 0x3000, 1), Slot("B.dll", 0x3004, 2)])
    blob = bytearray(built.data)
    struct.pack_into("<I", blob, rva_to_file_offset(built.offsets["import_descriptors"]), 0x7FFFF000)
    table = parse_import_table(bytes(blob))
    assert [t.module for t in table.thunks] == ["B.dll"]
    assert table.warnings[0].startswith("import descriptor 0: A.dll import lookup table at RVA 0x7ffff000")


def test_a_descriptor_table_outside_the_image_is_reported():
    built = build_importer([Slot("A.dll", 0x3000, 1)])
    blob = bytearray(built.data)
    struct.pack_into("<I", blob, built.offsets["data_directories"] + 8, 0x7FFFF000)
    table = parse_import_table(bytes(blob))
    assert table.thunks == () and table.warnings[0].startswith("imports unreadable: import descriptor at RVA")
    struct.pack_into("<I", blob, built.offsets["data_directories"] + 8 * 13, 0x7FFFF000)
    assert parse_import_table(bytes(blob)).warnings[1].startswith("delay-load imports unreadable")


def test_images_without_import_directories():
    plain = build_pe([])  # a DLL with an (empty) export directory only
    assert parse_import_table(plain.data).thunks == ()
    built = build_importer([Slot("A.dll", 0x3000, 1)])
    blob = bytearray(built.data)
    struct.pack_into("<I", blob, built.offsets["data_directories"] - 4, 1)  # NumberOfRvaAndSizes = 1: exports only
    assert parse_import_table(bytes(blob)).thunks == ()
    struct.pack_into("<I", blob, built.offsets["data_directories"] - 4, 13)  # imports, but no delay-load entry
    assert thunks(bytes(blob)) == [("A.dll", 0x3000, 1, False)]


def test_broken_headers_raise():
    with pytest.raises(ParseError, match="missing MZ signature"):
        parse_import_table(b"ZM" + bytes(0x100))
    with pytest.raises(ParseError):
        parse_import_table(b"")


def test_limits(monkeypatch):
    slots = [Slot("A.dll", 0x3000 + 4 * index, index + 1) for index in range(4)]
    built = build_importer(slots, no_lookup_table=True)
    monkeypatch.setattr(pe_imports, "MAX_THUNKS", 2)
    table = parse_import_table(built.data)
    assert len(table.thunks) == 2
    assert "A.dll: import lookup table not terminated within 2 entries" in table.warnings
    assert "more than 2 imported functions; the rest are not read" in table.warnings
    monkeypatch.setattr(pe_imports, "MAX_THUNKS", 100)
    monkeypatch.setattr(pe_imports, "MAX_IMPORT_DESCRIPTORS", 1)
    table = parse_import_table(build_importer(slots[:1] + [Slot("B.dll", 0x3100, 9),
                                                           Slot("C.dll", 0x3200, 3, delayed=True),
                                                           Slot("D.dll", 0x3204, 4, delayed=True)]).data)
    assert [t.module for t in table.thunks] == ["A.dll", "C.dll"]
    assert table.warnings == ("more than 1 import descriptors; the rest are not read",
                              "more than 1 delay-load descriptors; the rest are not read")


def test_rejected_thunks_count_against_the_global_cap(monkeypatch):
    # Every descriptor points at one shared table of reserved-bit entries: none of them becomes a thunk,
    # yet each one read must use up the single budget shared by all descriptors.
    slots = [Slot(f"{name}.dll", 0x3000 + 0x10 * index, index + 1) for index, name in enumerate("ABCD")]
    built = build_importer(slots)
    blob = bytearray(built.data)
    shared = 0x7000
    for index in range(32):
        struct.pack_into("<I", blob, rva_to_file_offset(shared) + 4 * index, 0x80010017)
    descriptors = rva_to_file_offset(built.offsets["import_descriptors"])
    for index in range(len(slots)):
        struct.pack_into("<I", blob, descriptors + 20 * index, shared)
    monkeypatch.setattr(pe_imports, "MAX_THUNKS", 8)
    calls = []
    original = pe_imports._thunk_ordinal

    def counting(value, size):
        calls.append(value)
        return original(value, size)

    monkeypatch.setattr(pe_imports, "_thunk_ordinal", counting)
    table = parse_import_table(bytes(blob))
    assert len(calls) <= 8
    assert "more than 8 imported functions; the rest are not read" in table.warnings
    assert table.thunks == ()


def test_the_walk_budget_is_shared_between_calls(monkeypatch):
    class Space:
        reads = 0

        def read(self, rva, size, what):
            Space.reads += 1
            return struct.pack("<I", 0x80010017)

    monkeypatch.setattr(pe_imports, "MAX_THUNKS", 16)
    state = pe_imports._State(())
    space = Space()
    for _call in range(2):
        pe_imports._walk(space, state, "X.dll", 0x1000, 0x2000, 4, False)
    assert Space.reads <= 16
    assert state.thunks == [] and state.entries == 16


def test_warnings_are_capped(monkeypatch):
    monkeypatch.setattr(pe_imports, "MAX_WARNINGS", 1)
    built = build_importer([Slot("A.dll", 0x3000, 1), Slot("B.dll", 0x3004, 2), Slot("C.dll", 0x3008, 3)])
    blob = bytearray(built.data)
    descriptors = rva_to_file_offset(built.offsets["import_descriptors"])
    for index in range(3):
        struct.pack_into("<I", blob, descriptors + 20 * index + 12, 0)
    assert parse_import_table(bytes(blob)).warnings == ("import descriptor 0: no imported DLL name",
                                                        "2 further warning(s) suppressed")


def test_low_level_errors_never_escape(monkeypatch):
    def explode(data, layout):
        raise IndexError("deep inside")

    monkeypatch.setattr(pe_imports, "_parse_import_table", explode)
    with pytest.raises(ParseError, match="internal error while parsing imports: IndexError: deep inside"):
        parse_import_table(b"MZ")


def test_fuzzed_images_raise_only_parse_errors():
    built = build_importer([Slot("WS2_32.dll", 0x3000, 23), Slot("KERNEL32.dll", 0x3100, None, "CreateFileW"),
                            Slot("OLEAUT32.dll", 0x3200, 6, delayed=True)], pe32_plus=True)
    generator = random.Random(1234)
    interesting = [0, 1, 0x7F, 0x80, 0xFF]
    inflated = [0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0x80010017, 0xFFFFFFFF]
    imports = rva_to_file_offset(IMPORTS_RVA)
    directories = built.offsets["data_directories"]
    for _round in range(2000):
        blob = bytearray(built.data)
        for _flip in range(generator.randint(1, 8)):
            if generator.random() < 0.25:
                # Inflated fields: directory RVAs and sizes, NumberOfRvaAndSizes, descriptor and thunk words.
                offset = generator.choice([directories - 4, directories + 8, directories + 12, directories + 8 * 13,
                                           imports + 4 * generator.randrange(0x80)])
                struct.pack_into("<I", blob, offset, generator.choice(inflated + [generator.getrandbits(32)]))
                continue
            # Bias the damage towards the headers and the import data, where it matters.
            region = generator.choice([(0, 0x200), (imports, imports + 0x200), (0, len(blob))])
            blob[generator.randrange(*region)] = generator.choice(interesting + [generator.randrange(256)])
        cut = len(blob) if generator.random() < 0.8 else generator.randrange(len(blob))
        try:
            table = parse_import_table(bytes(blob[:cut]))
        except ParseError:
            continue
        assert all(t.ordinal is None or 0 <= t.ordinal <= 0xFFFF for t in table.thunks)


def _lookup_table(built):
    descriptor = rva_to_file_offset(built.offsets["import_descriptors"])
    return rva_to_file_offset(struct.unpack_from("<I", built.data, descriptor)[0])


# ------------------------------------------------------------------ real Windows files (known answers)


# Opt-in: these read the host's own Windows files (System32/SysWOW64, the installed SDK), whose builds
# differ between machines and CI runners. Set ORDINAL_RESOLVER_REAL_BINARIES=1 to run them.
REAL_BINARIES = pytest.mark.skipif(not os.environ.get("ORDINAL_RESOLVER_REAL_BINARIES"),
                                   reason="opt-in: parses uncontrolled system binaries")


def _system_file(*parts):
    path = os.path.join(SYSTEM_ROOT, *parts)
    if sys.platform != "win32" or not os.path.isfile(path):
        pytest.skip(f"{path} not available")
    with open(path, "rb") as handle:
        return handle.read()


@REAL_BINARIES
def test_mrinfo_imports_winsock_by_ordinal():
    # MRINFO.EXE imports WS2_32 by ordinal only; in Binary Ninja its IAT slots read relocated extern addresses.
    x64 = parse_import_table(_system_file("System32", "MRINFO.EXE"))
    assert x64.by_rva()[0x4158] == ImportThunk("WS2_32.dll", 0x4158, 23)
    assert sum(t.ordinal is not None for t in x64.thunks if t.module.lower() == "ws2_32.dll") >= 10
    assert any(t.ordinal is None for t in x64.thunks)  # its other imports are by name
    x86 = parse_import_table(_system_file("SysWOW64", "MRINFO.EXE"))
    assert x86.thunk_size == 4 and x86.by_rva()[0x4000] == ImportThunk("WS2_32.dll", 0x4000, 115)


@REAL_BINARIES
def test_matches_pefile_on_system_executables():
    pefile = pytest.importorskip("pefile")
    folder = os.path.join(SYSTEM_ROOT, "System32")
    if sys.platform != "win32" or not os.path.isdir(folder):
        pytest.skip("no System32")
    checked = 0
    for name in ["MRINFO.EXE", "notepad.exe", "cmd.exe", "regedit.exe", "mmc.exe", "control.exe", "ws2_32.dll",
                 "shell32.dll", "comctl32.dll", "oleaut32.dll"]:
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        data = open(path, "rb").read()
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[1, 13])
        theirs = set()
        base = pe.OPTIONAL_HEADER.ImageBase
        for attribute, delayed in (("DIRECTORY_ENTRY_IMPORT", False), ("DIRECTORY_ENTRY_DELAY_IMPORT", True)):
            for entry in getattr(pe, attribute, []):
                for item in entry.imports:
                    theirs.add((entry.dll.decode(errors="backslashreplace"), item.address - base,
                                item.ordinal if item.import_by_ordinal else None, delayed))
        assert set(thunks(data)) == theirs, name
        checked += 1
    assert checked >= 4
