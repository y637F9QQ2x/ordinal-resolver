"""COFF import libraries and module-definition files as ordinal sources (core.import_lib)."""

import random
import struct
import tracemalloc

import pytest

from ordinal_resolver.core import import_lib
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.import_lib import (
    def_table,
    is_import_library,
    iter_import_library,
    ordinal_imports,
    parse_def,
    tables_from_import_library,
    undecorate_c_name,
)
from pdb_synth import archive, member, short_import

I386, AMD64, ARM64 = 0x14C, 0x8664, 0xAA64


def sample_library():
    return archive(
        member(b"/", b"\0" * 4),  # first linker member (ignored)
        member(b"//", b"ws2_32.dll/\n"),  # long-names member (ignored)
        member(b"ws2_32.dll/", short_import(I386, "_send@16", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(I386, "_socket@12", "WS2_32.dll", 23, 0)),
        member(b"ws2_32.dll/", short_import(I386, "_getaddrinfo@16", "WS2_32.dll", 7, 3)),  # by name
        member(b"ws2_32.dll/", short_import(AMD64, "send", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(ARM64, "send", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(0xA641, "#send$exit_thunk", "WS2_32.dll", 19, 0)),  # ARM64EC: skipped
        member(b"ws2_32.dll/", short_import(0xA641, "ec_only", "WS2_32.dll", 20, 0)),  # ARM64EC: skipped
        member(b"winspool/", short_import(AMD64, "EnumPrinterDataW", "WINSPOOL.DRV", 125, 0)),
        member(b"x.dll/", short_import(I386, "_send@16", "WS2_32.dll", 19, 0)),  # duplicate
        member(b"x.dll/", short_import(I386, "_sendto@24", "WS2_32.dll", 19, 0)),  # second name: first wins
        member(b"odd/", short_import(0x1234, "f", "ODD.dll", 1, 0)),  # unknown machine: skipped
        member(b"anon/", short_import(I386, "_g", "ANON.dll", 2, 0, version=1)),  # anonymous object: skipped
        member(b"obj.o/", b"\x4c\x01" + b"\0" * 19),  # a regular COFF object: ignored
    )


def test_tables_grouped_by_dll_and_architecture():
    tables = tables_from_import_library(sample_library(), "import library x.lib")
    summary = [(t.module, t.arch, t.as_dict(), t.source) for t in tables]
    assert summary == [
        ("winspool", "x64", {125: "EnumPrinterDataW"}, "import library x.lib"),
        ("ws2_32", "arm64", {19: "send"}, "import library x.lib"),
        ("ws2_32", "x64", {19: "send"}, "import library x.lib"),
        ("ws2_32", "x86", {19: "send", 23: "socket"}, "import library x.lib"),
    ]


def test_skipped_import_by_ordinal_objects_are_counted_by_reason():
    library = archive(
        member(b"ws2_32.dll/", short_import(I386, "_send@16", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(0xA641, "ec_only", "WS2_32.dll", 20, 0)),
        member(b"odd/", short_import(0x1234, "f", "ODD.dll", 1, 0)),
        member(b"odd/", short_import(0x1234, "g", "ODD.dll", 2, 0)),
        member(b"bad/", short_import(I386, "_ok@4", "   ", 3, 0)),  # no usable DLL name
        member(b"bad/", short_import(I386, "_bad\x01name", "BAD.dll", 4, 0)),  # not a symbol name
        member(b"ws2_32.dll/", short_import(I386, "_socket@12", "WS2_32.dll", 23, 3)),  # by name: not counted
    )
    skipped = {}
    tables = tables_from_import_library(library, "x.lib", skipped)
    assert [(t.module, t.as_dict()) for t in tables] == [("ws2_32", {19: "send"})]
    assert skipped == {"ARM64EC object": 1, "unknown machine": 2, "unusable DLL name": 1, "invalid symbol name": 1}
    assert tables_from_import_library(library, "x.lib") == tables  # the counter is optional
    full = {}
    tables_from_import_library(sample_library(), "x.lib", full)
    assert full == {"ARM64EC object": 2, "unknown machine": 1}


def test_ordinal_imports_lists_every_name():
    assert ordinal_imports(sample_library())[I386] == {19: ["send", "sendto"], 23: ["socket"]}
    entries = list(iter_import_library(sample_library()))
    assert [e.name_type for e in entries].count(3) == 1 and all(e.dll for e in entries)


def test_is_import_library():
    assert is_import_library(archive()) and not is_import_library(b"MZ") and not is_import_library(b"")


def test_empty_and_padded_archives():
    assert list(iter_import_library(archive())) == []
    assert list(iter_import_library(archive() + b"\n\n")) == []


@pytest.mark.parametrize("data,message", [
    (b"MZ" + b"\0" * 80, "not a COFF archive"),
    (b"!<thin>\n" + b"\0" * 80, "thin archives"),
    (b"!<ar", "not a COFF archive"),
    (archive() + b"garbage", "truncated archive member header"),
])
def test_bad_archives(data, message):
    with pytest.raises(ParseError, match=message):
        list(iter_import_library(data))


def test_bad_members():
    broken = archive(member(b"a/", b"xx"))[:-2]  # body shorter than the declared size
    with pytest.raises(ParseError):
        list(iter_import_library(broken))
    bad_header = bytearray(archive(member(b"a/", b"xx")))
    bad_header[8 + 58:8 + 60] = b"!!"
    with pytest.raises(ParseError, match="bad archive member header"):
        list(iter_import_library(bytes(bad_header)))
    bad_size = bytearray(archive(member(b"a/", b"xx")))
    bad_size[8 + 48:8 + 58] = b"-5        "
    with pytest.raises(ParseError, match="bad archive member size"):
        list(iter_import_library(bytes(bad_size)))
    empty_size = bytearray(archive(member(b"a/", b"xx")))
    empty_size[8 + 48:8 + 58] = b"          "
    with pytest.raises(ParseError, match="bad archive member size"):
        list(iter_import_library(bytes(empty_size)))


def test_bad_import_objects():
    body = bytearray(short_import(I386, "_f", "F.dll", 1, 0))
    body[12:16] = (999).to_bytes(4, "little")  # SizeOfData beyond the member
    with pytest.raises(ParseError, match="run past"):
        list(iter_import_library(archive(member(b"f/", bytes(body)))))
    nameless = short_import(I386, "", "F.dll", 1, 0)
    with pytest.raises(ParseError, match="lacks its symbol or DLL name"):
        list(iter_import_library(archive(member(b"f/", nameless))))
    long_name = short_import(I386, "x" * 5000, "F.dll", 1, 0)
    with pytest.raises(ParseError, match="too long"):
        list(iter_import_library(archive(member(b"f/", long_name))))


def _import_object(strings: bytes) -> bytes:
    return struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, I386, 0, len(strings), 1, 0) + strings


def test_short_import_strings_are_found_in_place():
    # A member full of NULs used to be split into one list slot per byte (about 9x its size).
    member_bytes = _import_object(bytes(16 * 1024 * 1024))
    tracemalloc.start()
    try:
        with pytest.raises(ParseError, match="lacks its symbol or DLL name"):
            import_lib._short_import(member_bytes, 0)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1024 * 1024
    with pytest.raises(ParseError, match="name too long"):
        import_lib._short_import(_import_object(b"f\0" + b"x" * 5000), 0)  # no second NUL: up to the end
    with pytest.raises(ParseError, match="lacks its symbol or DLL name"):
        import_lib._short_import(_import_object(b"no terminator"), 0)
    found = import_lib._short_import(_import_object(b"_f\0F.dll"), 0)
    assert (found.symbol, found.dll) == ("_f", "F.dll")
    found = import_lib._short_import(_import_object(b"_f\0F.dll\0trailing\0data"), 0)
    assert (found.symbol, found.dll) == ("_f", "F.dll")


def test_member_cap(monkeypatch):
    monkeypatch.setattr(import_lib, "MAX_MEMBERS", 2)
    with pytest.raises(ParseError, match="more than 2 members"):
        list(iter_import_library(sample_library()))


def test_low_level_errors_become_parse_errors(monkeypatch):
    def explode(member, offset):
        raise IndexError("boom")

    monkeypatch.setattr(import_lib, "_short_import", explode)
    with pytest.raises(ParseError, match="internal error"):
        list(iter_import_library(sample_library()))


def test_invalid_names_and_modules_are_skipped():
    data = archive(member(b"a/", short_import(I386, "_bad\x01name", "A.dll", 1, 0)),
                   member(b"b/", short_import(I386, "_ok", "\x01.dll", 2, 0)),
                   member(b"c/", short_import(I386, "_fine", "C.dll", 3, 0)))
    assert [(t.module, t.as_dict()) for t in tables_from_import_library(data)] == [("c", {3: "fine"})]


@pytest.mark.parametrize("name,machine,expected", [
    ("_send@16", I386, "send"), ("_strlen", I386, "strlen"), ("@FastCall@8", I386, "FastCall"),
    ("@notfast", I386, "@notfast"), ("?Foo@@YAXXZ", I386, "?Foo@@YAXXZ"), ("plain", I386, "plain"),
    ("_x64_keeps_underscore", AMD64, "_x64_keeps_underscore"), ("Vector@@16", AMD64, "Vector"),
    ("_name@x", I386, "name@x"),
])
def test_undecorate(name, machine, expected):
    assert undecorate_c_name(name, machine) == expected


def _length_fields(library: bytes):
    """Offsets of every archive member size field and every import object's SizeOfData."""
    sizes, data_sizes = [], []
    position = 8
    while position + 60 <= len(library):
        size = int(library[position + 48:position + 58])
        sizes.append(position + 48)
        if library[position + 60:position + 64] == b"\0\0\xff\xff":
            data_sizes.append(position + 60 + 12)
        position += 60 + size + (size & 1)
    return sizes, data_sizes


def test_fuzzed_libraries_raise_only_parse_errors():
    rng = random.Random(7)
    seed = sample_library()
    member_sizes, data_sizes = _length_fields(seed)
    assert member_sizes and data_sizes
    for _ in range(2000):
        data = bytearray(seed)
        for _ in range(rng.randint(1, 5)):
            if rng.random() < 0.2:
                # Inflated length fields: a member size (ten decimal digits) or an import object's SizeOfData.
                if rng.random() < 0.5:
                    offset = rng.choice(member_sizes)
                    if offset + 10 <= len(data):
                        data[offset:offset + 10] = str(rng.choice([0, 1, 4096, 99999999, 9999999999,
                                                                   rng.randrange(10 ** 10)])).encode().ljust(10)
                else:
                    offset = rng.choice(data_sizes)
                    if offset + 4 <= len(data):
                        struct.pack_into("<I", data, offset,
                                         rng.choice([0, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF, rng.getrandbits(32)]))
                continue
            position = rng.randrange(len(data))
            choice = rng.random()
            if choice < 0.6:
                data[position] = rng.choice([0, 0x20, 0x30, 0x39, 0x60, 0x0A, 0xFF, rng.randrange(256)])
            elif choice < 0.8:
                del data[position:position + rng.randint(1, 30)]
            else:
                data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 10)))
        try:
            tables = tables_from_import_library(bytes(data))
        except ParseError:
            continue
        assert all(t.module and t.arch for t in tables)


# ------------------------------------------------------------------ module-definition files

DEF = b"""; vendor SDK
LIBRARY "Contoso.Widgets.dll" BASE=0x10000000
DESCRIPTION 'widgets'
EXPORTS
    WidgetCreate        @1
    WidgetDestroy @ 2 NONAME
    WidgetAlias=WidgetCreate @3 PRIVATE
    "Quoted Name" @4 DATA
    Version @5
    NoOrdinal
    Forwarded = OTHER.Thing @6 NONAME
    exported == internal @7
STACKSIZE 0x1000
"""


def test_parse_def():
    library, entries = parse_def(DEF)
    assert library == "Contoso.Widgets.dll"
    assert entries == {1: "WidgetCreate", 2: "WidgetDestroy", 3: "WidgetAlias", 4: "Quoted Name", 5: "Version",
                       6: "Forwarded", 7: "exported"}
    table = def_table(DEF, source="module-definition file widgets.def")
    assert (table.module, table.arch, len(table)) == ("contoso.widgets", "any", 7)


def test_def_variants():
    assert parse_def(b"EXPORTS foo @3\n") == ("", {3: "foo"})
    assert parse_def(b"\xef\xbb\xbfNAME app.exe\nEXPORTS\n\tbar\t@9\n") == ("app.exe", {9: "bar"})
    assert parse_def(b"LIBRARY caf\xe9\nEXPORTS\n x @1\n")[0] == "caf\xe9"  # latin-1 fallback
    assert parse_def(b"LIBRARY\nEXPORTS\n x @1\n") == ("", {1: "x"})
    assert parse_def(b"LIBRARY a\nEXPORTS\n x @1\n x @1\n") == ("a", {1: "x"})  # repeated identically
    assert parse_def(b"LIBRARY a\nSECTIONS\n .text READ\nEXPORTS\n x @1\n") == ("a", {1: "x"})
    assert def_table(b"EXPORTS\n x @1\n", "fallback").module == "fallback"


@pytest.mark.parametrize("text,message", [
    (b"", "not a module-definition file"),
    (b"hello world\n", "not a module-definition statement"),
    (b"EXPORTS\n x @0\n", "outside 1..65535"),
    (b"EXPORTS\n x @70000\n", "outside 1..65535"),
    (b"EXPORTS\n x @1\n y @1\n", "exported twice"),
    (b"EXPORTS\n x @1 WEIRD\n", "unknown export attribute"),
    (b"EXPORTS\n @1\n", "malformed EXPORTS entry"),
    (b'EXPORTS\n "\x01" @1\n', "invalid export name"),
])
def test_bad_def_files(text, message):
    with pytest.raises(ParseError, match=message):
        parse_def(text)


def test_def_names_with_x86_decorations_are_not_ordinals():
    # MinGW and Wine .def files decorate stdcall names; "name@N" is one name, only " @N" is an ordinal.
    text = b'LIBRARY "WS2_32.dll"\nEXPORTS\nclosesocket@4\nWSAStartup@8\naccept@12\nbind@12\n'
    assert parse_def(text) == ("WS2_32.dll", {})
    text = b"LIBRARY WS2_32.dll\nEXPORTS\naccept@12 @1\nbind@12 @2 NONAME\n@fast@8 @3\nsend@16=_send@16 @19\n"
    assert parse_def(text) == ("WS2_32.dll", {1: "accept", 2: "bind", 3: "fast", 19: "send"})
    assert parse_def(b'EXPORTS\n "quoted@4"@5\n ?Cpp@@YAXXZ @6\n vec@@8 @7\n') == (
        "", {5: "quoted", 6: "?Cpp@@YAXXZ", 7: "vec@@8"})
    for line in (b" @ 1\n", b" @\n"):
        with pytest.raises(ParseError, match="malformed EXPORTS entry"):
            parse_def(b"EXPORTS\n" + line)


def test_quoted_library_name_with_spaces():
    assert parse_def(b'LIBRARY "my lib.dll" BASE=0x10000000\nEXPORTS\nfoo @1\n') == ("my lib.dll", {1: "foo"})
    assert def_table(b'NAME "my lib.dll"\nEXPORTS\nfoo @1\n').module == "my lib"
    assert parse_def(b'LIBRARY ""\nEXPORTS\nfoo @1\n') == ("", {1: "foo"})


def test_def_without_any_module_name():
    with pytest.raises(ParseError, match="names no LIBRARY"):
        def_table(b"EXPORTS\n x @1\n")


def test_def_line_cap(monkeypatch):
    monkeypatch.setattr(import_lib, "MAX_DEF_LINES", 3)
    with pytest.raises(ParseError, match="more than 3 lines"):
        parse_def(b"EXPORTS\n a @1\n b @2\n c @3\n")


# ------------------------------------------------------------------ the raw import-object reader


def test_ordinal_imports_lists_each_name_once_in_archive_order():
    lib = archive(
        member(b"/", b"\0" * 4),  # first linker member (ignored)
        member(b"ws2_32.dll/", short_import(I386, "_send@16", "WS2_32.dll", 19, 0)),
        member(b"ws2_32.dll/", short_import(I386, "_socket@12", "WS2_32.dll", 23, 0)),
        member(b"ws2_32.dll/", short_import(I386, "_getaddrinfo@16", "WS2_32.dll", 7, 3)),  # by name: skipped
        member(b"ws2_32.dll/", short_import(AMD64, "send", "WS2_32.dll", 19, 0)),
        member(b"mfc.dll/", short_import(I386, "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z", "MFC42.DLL", 1575, 0)),
        member(b"x.dll/", short_import(I386, "_send@16", "WS2_32.dll", 19, 0)),  # duplicate kept once
        member(b"obj.o/", b"\x4c\x01" + b"\0" * 19),  # a regular COFF object: ignored
    )
    assert ordinal_imports(lib) == {
        I386: {19: ["send"], 23: ["socket"], 1575: ["?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"]},
        AMD64: {19: ["send"]},
    }
    entries = list(iter_import_library(lib))
    assert [e.name_type for e in entries] == [0, 0, 3, 0, 0, 0]
    assert entries[2].symbol == "_getaddrinfo@16" and entries[2].dll == "WS2_32.dll"


def test_import_library_reader_errors():
    with pytest.raises(ParseError, match="not a COFF archive"):
        list(iter_import_library(b"MZ" + b"\0" * 80))
    broken = archive(member(b"a/", b"xx"))[:-2]  # body shorter than the declared size
    with pytest.raises(ParseError):
        list(iter_import_library(broken))
    bad_header = bytearray(archive(member(b"a/", b"xx")))
    bad_header[8 + 58:8 + 60] = b"!!"
    with pytest.raises(ParseError, match="bad archive member header"):
        list(iter_import_library(bytes(bad_header)))


@pytest.mark.parametrize("name,machine,expected", [
    ("?Foo@@YAXXZ", AMD64, "?Foo@@YAXXZ"), ("name@notdigits", AMD64, "name@notdigits"), ("plain", AMD64, "plain"),
])
def test_undecorate_keeps_names_without_x86_decorations(name, machine, expected):
    assert undecorate_c_name(name, machine) == expected


def test_fuzzed_ordinal_imports_raise_only_parse_errors():
    rng = random.Random(42)
    seed = archive(*(member(f"m{i}.dll/".encode(), short_import(I386, f"_f{i}@4", "M.dll", i, i % 4))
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
            result = ordinal_imports(bytes(data))
        except ParseError:
            continue
        assert all(isinstance(o, int) and names for table in result.values() for o, names in table.items())
