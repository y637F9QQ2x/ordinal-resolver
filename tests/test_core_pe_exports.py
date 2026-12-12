import os
import struct
import sys
import tracemalloc

import pytest

from ordinal_resolver.core import pe_exports
from ordinal_resolver.core.byte_reader import ByteReader
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.pe_exports import (
    MAX_EXPORT_FUNCTIONS,
    MAX_EXPORT_NAMES,
    MAX_SECTIONS,
    MAX_WARNINGS,
    ExportEntry,
    Forwarder,
    machine_arch,
    parse_export_directory,
    parse_forwarder,
    parse_pe_exports,
    parse_pe_headers,
)
from pe_synth import TEXT_RVA, Export, build_pe, expected_entries, named, sample_exports

SYSTEM_ROOT = os.environ.get("SystemRoot", "")  # set on every Windows host; the opt-in tests skip without it


def rows(directory):
    return [(e.name, e.ordinal, e.is_forwarder, e.forwarder_name) for e in directory.entries]


@pytest.mark.parametrize("pe32_plus", [False, True])
@pytest.mark.parametrize("layout", ["file", "image"])
def test_round_trip_of_named_aliased_noname_and_forwarded_exports(pe32_plus, layout):
    exports = sample_exports()
    built = build_pe(exports, pe32_plus=pe32_plus, layout=layout)
    directory = parse_export_directory(built.data, layout=layout)
    assert rows(directory) == expected_entries(exports, built.base)
    assert directory.dll_name == "synth.dll"
    assert directory.ordinal_base == 1 and directory.number_of_functions == 9
    assert directory.number_of_names == 6 and directory.timestamp == 0x12345678
    assert directory.present and directory.warnings == ()
    assert directory.arch == ("x64" if pe32_plus else "x86")
    by_name = {e.name: e for e in directory.entries}
    assert by_name["accept"].rva == TEXT_RVA and by_name["send"].rva == by_name["send_alias"].rva
    assert by_name["forwarded_name"].is_forwarder and by_name["forwarded_name"].forwarder_name == "NTDLL.RtlAllocateHeap"
    assert parse_pe_exports(built.data, layout=layout) == list(directory.entries)


def test_entries_are_ordinal_ordered_and_skip_unused_slots():
    built = build_pe([named(10, "a"), named(14, "b")])
    directory = parse_export_directory(built.data)
    assert [(e.name, e.ordinal) for e in directory.entries] == [("a", 10), ("b", 14)]
    assert directory.number_of_functions == 5  # slots 11..13 are zero and skipped


def test_names_by_ordinal_and_entry_lookup():
    directory = parse_export_directory(build_pe(sample_exports()).data)
    assert directory.names_by_ordinal() == {1: "accept", 2: "bind", 5: "send", 6: "forwarded_name", 9: "htons"}
    assert directory.entry_for_ordinal(3) == ExportEntry(None, 3, TEXT_RVA + 0x20, False, None)
    assert directory.entry_for_ordinal(4) is None
    assert directory.entry_for_ordinal(7).forwarder_name == "WS2_32.#23"


@pytest.mark.parametrize("base", [0, 1, 100, 256, 0xFFF0])
def test_ordinal_base_biases_every_ordinal(base):
    exports = [named(base, "first"), Export(base + 1), named(base + 3, "fourth")]
    built = build_pe(exports, base=base)
    directory = parse_export_directory(built.data)
    assert directory.ordinal_base == base
    assert [(e.name, e.ordinal) for e in directory.entries] == [("first", base), (None, base + 1),
                                                                ("fourth", base + 3)]


def test_name_ordinal_table_holds_unbiased_indexes():
    # The classic pitfall: the table value is an EAT index, the exported ordinal is base + index.
    built = build_pe([named(10, "ten"), named(11, "eleven")], base=10)
    raw = built.data
    first_index = struct.unpack_from("<H", raw, built.offsets["name_ordinals"])[0]
    assert first_index in (0, 1)  # unbiased
    assert parse_export_directory(raw).names_by_ordinal() == {10: "ten", 11: "eleven"}


def test_ordinal_only_exports_have_no_name():
    built = build_pe([Export(5), Export(6), Export(8)], base=5)
    entries = parse_pe_exports(built.data)
    assert [(e.name, e.ordinal) for e in entries] == [(None, 5), (None, 6), (None, 8)]
    assert all(not e.is_forwarder for e in entries)


def test_named_export_with_zero_rva_is_kept():
    built = build_pe([Export(1, ("ghost",), rva=0), named(2, "real")])
    entries = parse_pe_exports(built.data)
    assert [(e.name, e.rva) for e in entries] == [("ghost", 0), ("real", TEXT_RVA + 0x10)]


def test_no_export_directory():
    built = build_pe([named(1, "x")], with_exports=False)
    directory = parse_export_directory(built.data)
    assert not directory.present and directory.entries == () and directory.dll_name is None
    assert parse_pe_exports(built.data) == []


def test_zero_data_directories_means_no_exports():
    built = build_pe([named(1, "x")])
    data = built.patched("rva_count", "<I", 0)
    assert parse_export_directory(data).present is False


def test_missing_dll_name_is_none():
    built = build_pe([named(1, "x")], dll_name=None)
    assert parse_export_directory(built.data).dll_name is None


def test_unreadable_dll_name_is_a_warning():
    built = build_pe([named(1, "x")])
    data = built.patched("export_directory", "<I", 0x7FFF0000, 12)
    directory = parse_export_directory(data)
    assert directory.dll_name is None and directory.names_by_ordinal() == {1: "x"}
    assert any("DLL name unreadable" in w for w in directory.warnings)


@pytest.mark.parametrize("data,message", [
    (b"", "DOS header"),
    (b"MZ", "DOS header"),
    (b"ZM" + bytes(62), "MZ"),
])
def test_rejects_non_pe_input(data, message):
    with pytest.raises(ParseError, match=message):
        parse_export_directory(data)


def test_rejects_bad_pe_signature_and_lfanew():
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError, match="PE signature"):
        parse_export_directory(built.patched("pe_signature", "<I", 0x00004550 ^ 0xFF))
    with pytest.raises(ParseError, match="PE signature"):
        parse_export_directory(built.patched("e_lfanew", "<I", 0xFFFFFFF0))


def test_rejects_unknown_optional_header_magic():
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError, match="optional header magic 0x107"):
        parse_export_directory(built.patched("optional", "<H", 0x107))


@pytest.mark.parametrize("cut", [0x84, 0x90, 0x9A, 0xB0, 0xD0, 0xF0])
def test_truncated_headers(cut):
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError):
        parse_export_directory(built.data[:cut])


def test_truncated_data_directory_table_is_a_warning():
    built = build_pe([named(1, "x")])
    headers = parse_pe_headers(built.data[: built.offsets["data_directories"] + 4])
    assert headers.data_directories == () and "data directory table truncated after 0 entries" in headers.warnings


def test_export_directory_outside_every_section():
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError, match="outside every section"):
        parse_export_directory(built.patched("data_directories", "<I", 0x00F00000))


def test_function_and_name_count_caps():
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError, match="NumberOfFunctions"):
        parse_export_directory(built.patched("export_directory", "<I", MAX_EXPORT_FUNCTIONS + 1, 20))
    with pytest.raises(ParseError, match="NumberOfNames"):
        parse_export_directory(built.patched("export_directory", "<I", MAX_EXPORT_NAMES + 1, 24))


def test_eat_problems_are_fatal():
    built = build_pe([named(1, "x")])
    with pytest.raises(ParseError, match="export address table RVA is zero"):
        parse_export_directory(built.patched("export_directory", "<I", 0, 28))
    with pytest.raises(ParseError, match="export address table"):
        parse_export_directory(built.patched("export_directory", "<I", 0x5000, 20))  # runs past .edata


def test_name_tables_with_zero_rva_are_ignored_with_a_warning():
    built = build_pe([named(1, "x"), named(2, "y")])
    directory = parse_export_directory(built.patched("export_directory", "<I", 0, 32))
    assert [e.name for e in directory.entries] == [None, None]
    assert any("RVA is zero" in w for w in directory.warnings)


def test_unreadable_name_tables_are_ignored_with_a_warning():
    built = build_pe([named(1, "x")])
    directory = parse_export_directory(built.patched("export_directory", "<I", 0x00F00000, 36))
    assert [e.name for e in directory.entries] == [None]
    assert any("name tables unreadable" in w for w in directory.warnings)


def test_bad_individual_names_are_skipped():
    built = build_pe([named(1, "aa"), named(2, "bb"), named(3, "cc")])
    data = bytearray(built.data)
    struct.pack_into("<I", data, built.offsets["name_pointers"], 0x00F00000)  # "aa" -> nowhere
    struct.pack_into("<H", data, built.offsets["name_ordinals"] + 2, 40)  # "bb" -> index beyond the EAT
    dll_name_offset = built.offsets["dll_name"]
    cc_offset = dll_name_offset + len(b"synth.dll\0") + 6
    data[cc_offset] = 0  # "cc" becomes ""
    directory = parse_export_directory(bytes(data))
    assert [e.name for e in directory.entries] == [None, None, None]
    joined = "\n".join(directory.warnings)
    assert "name #0 unreadable" in joined and "EAT index 40" in joined and "name #2 is empty" in joined


def _section_alignment(data: bytes, built, value: int) -> bytes:
    return Patch(data).u32(built.offsets["optional"] + 32, value).data


def test_unterminated_name_at_the_end_of_the_section():
    # With SectionAlignment == FileAlignment the section ends where its raw data ends: no zero fill.
    built = build_pe([named(1, "x" * 10)])
    data = bytearray(built.data)
    name_rva = struct.unpack_from("<I", data, built.offsets["name_pointers"])[0]
    name_offset = built.offsets["export_directory"] + (name_rva - built.rvas["export_directory"])
    data[name_offset:] = b"y" * (len(data) - name_offset)  # no NUL until the end of the file
    edata_header = built.offsets["section_table"] + 40
    struct.pack_into("<I", data, edata_header + 8, len(data) - built.offsets["export_directory"])  # vsize = raw
    directory = parse_export_directory(_section_alignment(bytes(data), built, 0x200))
    assert directory.entries[0].name is None
    assert any("name #0 unreadable" in w and "unterminated" in w for w in directory.warnings)


def test_unterminated_name_is_ended_by_the_zero_fill_of_the_aligned_section():
    # Same bytes, but the section is mapped in 4 KiB pages: memory past the raw data is zero.
    built = build_pe([named(1, "x" * 10)])
    data = bytearray(built.data)
    name_rva = struct.unpack_from("<I", data, built.offsets["name_pointers"])[0]
    name_offset = built.offsets["export_directory"] + (name_rva - built.rvas["export_directory"])
    data[name_offset:] = b"y" * (len(data) - name_offset)
    name = parse_export_directory(bytes(data)).entries[0].name
    assert name == "y" * (len(data) - name_offset)


def test_overlong_names_are_skipped():
    built = build_pe([named(1, "n" * (pe_exports.MAX_NAME_LENGTH + 1)), named(2, "short")])
    directory = parse_export_directory(built.data)
    assert directory.names_by_ordinal() == {2: "short"}
    assert any("longer than 4096" in w for w in directory.warnings)
    assert parse_export_directory(build_pe([named(1, "n" * pe_exports.MAX_NAME_LENGTH)]).data).entries[0].name


def test_non_ascii_names_are_decoded_deterministically():
    built = build_pe([named(1, "x")])
    data = bytearray(built.data)
    name_rva = struct.unpack_from("<I", data, built.offsets["name_pointers"])[0]
    offset = built.offsets["export_directory"] + (name_rva - built.rvas["export_directory"])
    data[offset] = 0xFF
    assert parse_export_directory(bytes(data)).entries[0].name == "\\xff"


def _name_offset(built, data, position):
    name_rva = struct.unpack_from("<I", data, built.offsets["name_pointers"] + 4 * position)[0]
    return name_rva, built.offsets["export_directory"] + (name_rva - built.rvas["export_directory"])


def test_names_sharing_one_undecodable_string_are_decoded_once():
    # Every name pointer names one 4096-byte string that is not UTF-8: each entry would otherwise hold
    # its own 16 KiB escaped copy.
    exports = [named(i, f"n{i:04}") for i in range(1, 4096)] + [named(4096, "x" * 4096)]
    built = build_pe(exports)
    data = bytearray(built.data)
    long_rva, long_offset = _name_offset(built, data, 4095)
    data[long_offset:long_offset + 4096] = b"\xFF" * 4096
    for position in range(4096):
        struct.pack_into("<I", data, built.offsets["name_pointers"] + 4 * position, long_rva)
    data = bytes(data)
    tracemalloc.start()
    try:
        directory = parse_export_directory(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    names = {entry.name for entry in directory.entries}
    assert names == {"\\xff" * 4096} and len(directory.entries) == 4096
    assert peak < 16 * 1024 * 1024


def test_export_string_byte_budget(monkeypatch):
    # Distinct, overlapping pointers (suffixes of one long name) defeat a per-RVA cache; the byte budget
    # still bounds them.
    exports = [named(i, f"n{i:02}") for i in range(1, 64)] + [named(64, "y" * 1000)]
    built = build_pe(exports)
    data = bytearray(built.data)
    long_rva, _offset = _name_offset(built, data, 63)
    for position in range(64):
        struct.pack_into("<I", data, built.offsets["name_pointers"] + 4 * position, long_rva + 10 * position)
    data = bytes(data)
    directory = parse_export_directory(data)
    assert sorted(len(entry.name) for entry in directory.entries) == sorted(1000 - 10 * p for p in range(64))
    monkeypatch.setattr(pe_exports, "MAX_EXPORT_STRING_BYTES", 10_000)
    with pytest.raises(ParseError, match="export names and forwarders exceed 10000 bytes"):
        parse_export_directory(data)


def test_undecodable_export_string_budget(monkeypatch):
    built = build_pe([named(1, "a"), named(2, "z" * 200)])
    data = bytearray(built.data)
    _rva, offset = _name_offset(built, data, 1)
    data[offset:offset + 200] = b"\xFF" * 200
    data = bytes(data)
    monkeypatch.setattr(pe_exports, "MAX_UNDECODABLE_BYTES", 200)
    assert parse_export_directory(data).names_by_ordinal() == {1: "a", 2: "\\xff" * 200}
    monkeypatch.setattr(pe_exports, "MAX_UNDECODABLE_BYTES", 100)
    with pytest.raises(ParseError, match="not UTF-8"):
        parse_export_directory(data)
    # Valid UTF-8 never counts against the undecodable budget.
    assert parse_export_directory(build_pe([named(1, "a"), named(2, "z" * 200)]).data).names_by_ordinal()[2] == \
        "z" * 200


def test_forwarders_sharing_one_string_are_decoded_once(monkeypatch):
    exports = [Export(1, (), forwarder="X.Y")] + [Export(i) for i in range(2, 51)]
    built = build_pe(exports)
    data = bytearray(built.data)
    forwarder_rva = struct.unpack_from("<I", data, built.offsets["eat"])[0]
    forwarder_offset = built.offsets["export_directory"] + (forwarder_rva - built.rvas["export_directory"])
    data[forwarder_offset:forwarder_offset + 3] = b"X.\xFF"
    for index in range(50):
        struct.pack_into("<I", data, built.offsets["eat"] + 4 * index, forwarder_rva)
    monkeypatch.setattr(pe_exports, "MAX_UNDECODABLE_BYTES", 3)  # one decode fits, fifty would not
    entries = parse_export_directory(bytes(data)).entries
    assert len(entries) == 50
    assert all(entry.is_forwarder and entry.forwarder_name == "X.\\xff" for entry in entries)


def test_string_ended_by_the_sections_zero_fill():
    # The raw data stops in the middle of the last name; the loader's zero fill terminates it in memory.
    built = build_pe([named(1, "tail")], edata_virtual_padding=0x100)
    data = bytearray(built.data)
    name_rva = struct.unpack_from("<I", data, built.offsets["name_pointers"])[0]
    raw_end = built.offsets["export_directory"] + (name_rva - built.rvas["export_directory"]) + 2
    edata_header = built.offsets["section_table"] + 40
    struct.pack_into("<I", data, edata_header + 16, raw_end - built.offsets["export_directory"])  # SizeOfRawData
    directory = parse_export_directory(bytes(data[:raw_end]))
    assert directory.entries[0].name == "ta"


def test_reads_inside_the_zero_fill():
    built = build_pe([named(1, "x")], edata_virtual_padding=0x200)
    data = bytearray(built.data)
    edata_header = built.offsets["section_table"] + 40
    virtual_size = struct.unpack_from("<I", data, edata_header + 8)[0]
    name_pointer = built.offsets["name_pointers"]
    struct.pack_into("<I", data, name_pointer, built.rvas["export_directory"] + virtual_size - 4)
    directory = parse_export_directory(bytes(data))
    assert directory.entries[0].name is None and any("is empty" in w for w in directory.warnings)


def test_forwarder_string_unreadable_is_a_warning():
    built = build_pe([Export(1, ("f",), forwarder="A." + "B" * pe_exports.MAX_FORWARDER_LENGTH)])
    directory = parse_export_directory(built.data)
    entry = directory.entries[0]
    assert entry.is_forwarder and entry.forwarder_name is None and entry.name == "f"
    assert any("forwarder of ordinal 1 unreadable" in w for w in directory.warnings)


def test_empty_forwarder_string_is_none():
    built = build_pe([Export(1, ("f",), forwarder="")])
    entry = parse_export_directory(built.data).entries[0]
    assert entry.is_forwarder and entry.forwarder_name is None


def test_export_size_decides_what_is_a_forwarder():
    built = build_pe([Export(1, ("f",), forwarder="A.B")])
    data = built.patched("data_directories", "<I", 40, 4)  # export directory covers only its header now
    entry = parse_export_directory(data).entries[0]
    assert not entry.is_forwarder and entry.forwarder_name is None


def test_warning_list_is_capped():
    exports = [named(i, f"n{i:03}") for i in range(1, 101)]
    built = build_pe(exports)
    data = bytearray(built.data)
    for position in range(100):
        struct.pack_into("<I", data, built.offsets["name_pointers"] + 4 * position, 0x00F00000)
    warnings = parse_export_directory(bytes(data)).warnings
    assert len(warnings) == MAX_WARNINGS + 1 and warnings[-1] == "36 further warning(s) suppressed"


def test_section_count_cap_and_truncated_section_table():
    built = build_pe([named(1, "x")])
    headers = parse_pe_headers(built.patched("coff", "<H", 0xFFFF, 2))
    assert len(headers.sections) <= MAX_SECTIONS
    assert any("sections declared" in w for w in headers.warnings)
    assert any("section table truncated" in w for w in headers.warnings)


def test_export_directory_in_the_header_area():
    # Tiny images keep everything in the headers; RVAs below SizeOfHeaders map straight to the file.
    built = build_pe([named(1, "x")])
    data = bytearray(built.data)
    blob_start = built.offsets["export_directory"]
    blob = bytes(data[blob_start:blob_start + 0x80])
    rebased = bytearray(blob)
    delta = built.rvas["export_directory"] - 0x100
    for field_offset in (12, 28, 32, 36):
        value = struct.unpack_from("<I", rebased, field_offset)[0]
        struct.pack_into("<I", rebased, field_offset, value - delta)
    for offset in (built.offsets["name_pointers"] - blob_start,):
        value = struct.unpack_from("<I", rebased, offset)[0]
        struct.pack_into("<I", rebased, offset, value - delta)
    data[0x100:0x100 + len(rebased)] = rebased
    struct.pack_into("<I", data, built.offsets["data_directories"], 0x100)
    directory = parse_export_directory(bytes(data))
    assert directory.names_by_ordinal() == {1: "x"} and directory.dll_name == "synth.dll"


def test_header_area_string_must_end_inside_the_headers():
    built = build_pe([named(1, "x")])
    data = bytearray(built.data)
    data[0x1F0:0x200] = b"A" * 16  # last bytes of the headers, no terminator before .text
    data = bytes(data)
    directory = parse_export_directory(
        Patch(data).u32(built.offsets["export_directory"] + 12, 0x1F0).data)
    assert directory.dll_name is None and any("DLL name unreadable" in w for w in directory.warnings)


def test_raw_pointer_is_rounded_down_to_512():
    built = build_pe([named(1, "x")])
    edata_header = built.offsets["section_table"] + 40
    raw_pointer = struct.unpack_from("<I", built.data, edata_header + 20)[0]
    data = Patch(built.data).u32(edata_header + 20, raw_pointer + 0x1FF).data
    assert parse_export_directory(data).names_by_ordinal() == {1: "x"}


def test_unaligned_file_alignment_keeps_raw_pointer():
    built = build_pe([named(1, "x")])
    data = Patch(built.data).u32(built.offsets["optional"] + 36, 0x100).data  # FileAlignment < 512
    assert parse_export_directory(data).names_by_ordinal() == {1: "x"}


def test_overlapping_sections_use_the_first_match_in_table_order():
    built = build_pe([named(1, "x")])
    text_header = built.offsets["section_table"]
    # Grow .text over .edata.  The loader rejects such images; this parser resolves the overlap through
    # the first section in table order (.text), whose zero fill makes the export directory all zeros.
    data = Patch(built.data).u32(text_header + 8, 0x3000).data
    directory = parse_export_directory(data)
    assert directory.present and directory.entries == () and directory.dll_name is None
    space = pe_exports._AddressSpace(ByteReader(data), parse_pe_headers(data), "file")
    assert space.read(TEXT_RVA, 1, "probe") == b"\xC3"
    assert space.read(built.rvas["export_directory"], 4, "probe") == bytes(4)


def test_section_without_raw_data_reads_as_zeros():
    built = build_pe([named(1, "x")])
    edata_header = built.offsets["section_table"] + 40
    data = Patch(built.data).u32(edata_header + 20, 0).data  # PointerToRawData = 0: uninitialised data
    directory = parse_export_directory(data)
    assert directory.entries == () and directory.number_of_functions == 0


def test_reads_running_past_a_section_end_fail():
    built = build_pe([named(1, "x")])
    space = pe_exports._AddressSpace(ByteReader(built.data), parse_pe_headers(built.data), "file")
    with pytest.raises(ParseError, match="runs past the end of its section"):
        space.read(built.rvas["export_directory"] + 0xFF0, 0x20, "probe")
    with pytest.raises(ParseError, match="runs past the end of the headers"):
        space.read(0x1F0, 0x20, "probe")  # starts in the headers, ends past them
    with pytest.raises(ParseError, match="outside every section"):
        space.read(0x5000, 4, "probe")
    with pytest.raises(ParseError, match="outside every section"):
        space.cstring(0x7000, 10, "probe")


def test_invalid_layout_is_a_value_error():
    with pytest.raises(ValueError):
        parse_export_directory(b"MZ", layout="memory")


def test_input_size_cap(monkeypatch):
    monkeypatch.setattr(pe_exports, "MAX_INPUT_SIZE", 64)
    with pytest.raises(ParseError, match="exceeds"):
        parse_export_directory(build_pe([named(1, "x")]).data)


def test_low_level_errors_are_converted(monkeypatch):
    def broken(data, layout):
        raise IndexError("boom")

    monkeypatch.setattr(pe_exports, "_parse_export_directory", broken)
    with pytest.raises(ParseError, match="internal error"):
        parse_export_directory(b"")


def test_byte_reader_input_is_accepted():
    built = build_pe([named(1, "x")])
    assert parse_export_directory(ByteReader(built.data)).names_by_ordinal() == {1: "x"}


@pytest.mark.parametrize("machine,arch", [(0x14C, "x86"), (0x8664, "x64"), (0xAA64, "arm64"), (0xA641, "arm64"),
                                          (0x1C4, "arm"), (0x200, "ia64"), (0x1234, "")])
def test_machine_arch(machine, arch):
    assert machine_arch(machine) == arch


def test_headers():
    built = build_pe([named(1, "x")], pe32_plus=True)
    headers = parse_pe_headers(built.data)
    assert headers.is_pe32_plus and headers.image_base == 0x180000000 and headers.arch == "x64"
    assert headers.section_alignment == 0x1000 and headers.file_alignment == 0x200
    assert [s.name for s in headers.sections] == [".text", ".edata"]
    assert headers.data_directories[0][0] == built.rvas["export_directory"] and len(headers.data_directories) == 16


@pytest.mark.parametrize("text,expected", [
    ("NTDLL.RtlAllocateHeap", Forwarder("NTDLL", "RtlAllocateHeap", None)),
    ("WS2_32.#23", Forwarder("WS2_32", None, 23)),
    ("api-ms-win-core-synch-l1-2-0.Sleep", Forwarder("api-ms-win-core-synch-l1-2-0", "Sleep", None)),
    ("a.b.c", Forwarder("a.b", "c", None)),
    ("X.#65535", Forwarder("X", None, 65535)),
    ("X.#65536", None), ("X.#", None), ("X.#12a", None), ("X.#123456", None), ("X.#\u0661", None),
    ("NoDot", None), (".Name", None), ("Module.", None), ("", None), (None, None), ("A." + "b" * 6000, None),
])
def test_parse_forwarder(text, expected):
    assert parse_forwarder(text) == expected


class Patch:
    def __init__(self, data: bytes) -> None:
        self.data = bytes(data)

    def u32(self, offset: int, value: int) -> "Patch":
        blob = bytearray(self.data)
        struct.pack_into("<I", blob, offset, value)
        self.data = bytes(blob)
        return self


# ------------------------------------------------------------------ real Windows DLLs (known answers)

# Opt-in: these read the host's own Windows files (System32/SysWOW64, the installed SDK), whose builds
# differ between machines and CI runners. Set ORDINAL_RESOLVER_REAL_BINARIES=1 to run them.
REAL_BINARIES = pytest.mark.skipif(not os.environ.get("ORDINAL_RESOLVER_REAL_BINARIES"),
                                   reason="opt-in: parses uncontrolled system binaries")


def _system_dll(*parts):
    path = os.path.join(SYSTEM_ROOT, *parts)
    if sys.platform != "win32" or not os.path.isfile(path):
        pytest.skip(f"{path} not available")
    with open(path, "rb") as handle:
        return handle.read()


@REAL_BINARIES
@pytest.mark.parametrize("folder", ["System32", "SysWOW64"])
def test_ws2_32_known_ordinals(folder):
    directory = parse_export_directory(_system_dll(folder, "ws2_32.dll"))
    names = directory.names_by_ordinal()
    # Winsock 1.1 ordinals, unchanged since Windows 95 (also listed in ws2_32.lib by ordinal).
    assert (names[1], names[3], names[4], names[9], names[16]) == ("accept", "closesocket", "connect", "htons", "recv")
    assert names[19] == "send" and names[23] == "socket"
    assert (names[111], names[115], names[116]) == ("WSAGetLastError", "WSAStartup", "WSACleanup")
    assert directory.dll_name.lower() == "ws2_32.dll"


@REAL_BINARIES
@pytest.mark.parametrize("folder", ["System32", "SysWOW64"])
def test_oleaut32_known_ordinals(folder):
    names = parse_export_directory(_system_dll(folder, "oleaut32.dll")).names_by_ordinal()
    assert (names[2], names[6], names[7], names[8], names[9]) == (
        "SysAllocString", "SysFreeString", "SysStringLen", "VariantInit", "VariantClear")


@REAL_BINARIES
def test_matches_pefile_on_system_dlls():
    pefile = pytest.importorskip("pefile")
    folder = os.path.join(SYSTEM_ROOT, "System32")
    if sys.platform != "win32" or not os.path.isdir(folder):
        pytest.skip("no System32")
    checked = 0
    for name in ["ws2_32.dll", "wsock32.dll", "oleaut32.dll", "comctl32.dll", "shlwapi.dll", "kernel32.dll",
                 "ntdll.dll", "user32.dll", "advapi32.dll", "msvcrt.dll", "ole32.dll", "gdi32.dll"]:
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        data = open(path, "rb").read()
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        theirs = {(s.ordinal, s.name.decode() if s.name else None, s.address,
                   s.forwarder.decode() if s.forwarder else None) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        ours = {(e.ordinal, e.name, e.rva, e.forwarder_name) for e in parse_pe_exports(data)}
        assert ours == theirs, name
        checked += 1
    assert checked >= 5


@REAL_BINARIES
@pytest.mark.skipif(not os.environ.get("ORDINAL_RESOLVER_SLOW"), reason="set ORDINAL_RESOLVER_SLOW=1 to run")
def test_matches_pefile_on_every_system_dll():
    """Opt-in: every DLL of System32 and SysWOW64; differences must come from pefile's own limits."""
    pefile = pytest.importorskip("pefile")
    import glob

    paths = sorted(glob.glob(os.path.join(SYSTEM_ROOT, "System32", "*.dll")) +
                   glob.glob(os.path.join(SYSTEM_ROOT, "SysWOW64", "*.dll")))
    if not paths:
        pytest.skip("no system DLLs")
    compared = 0
    for path in paths:
        try:
            data = open(path, "rb").read()
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        except (OSError, pefile.PEFormatError):
            continue
        symbols = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        theirs = {(s.ordinal, s.name.decode("utf-8", "backslashreplace") if s.name else None, s.address,
                   s.forwarder.decode() if s.forwarder else None) for s in (symbols.symbols if symbols else [])}
        ours = {(e.ordinal, e.name, e.rva, e.forwarder_name) for e in parse_pe_exports(data)}
        compared += 1
        if ours == theirs:
            continue
        # pefile stops early on large tables and cuts names at 512 bytes; nothing else may differ.
        truncated = {(o, n[:512] if n else n, r, f) for o, n, r, f in ours}
        assert theirs <= truncated, path
    assert compared > 100
