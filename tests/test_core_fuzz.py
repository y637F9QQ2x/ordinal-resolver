"""Seeded fuzzing of every parser: malformed input may only ever raise ParseError.

Every test uses ``random.Random(42)`` (or a seed derived from it), so failures
reproduce exactly.  Each parser sees at least 2,000 inputs.
"""

import gzip
import json
import random
import struct

import pytest

from ordinal_resolver.core.byte_reader import ByteReader
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.import_lib import def_table, parse_def
from ordinal_resolver.core.names import is_valid_symbol_name
from ordinal_resolver.core.ordinal_map import (
    FORMAT,
    MAX_JSON_BYTES,
    MapDocument,
    MapTable,
    compress,
    decode_document,
    encode_document,
    gunzip_limited,
)
from ordinal_resolver.core.pe_exports import (
    MAX_EXPORT_FUNCTIONS,
    MAX_WARNINGS,
    parse_export_directory,
    parse_forwarder,
    parse_pe_headers,
)
from ordinal_resolver.core.planner import ImportSymbol, build_plan
from ordinal_resolver.core.symbol_parser import format_ordinal_symbol, parse_ordinal_symbol, parse_ordinal_symbol_ex
from pe_synth import Export, build_pe, named, sample_exports

INTERESTING_U32 = [0, 1, 2, 0x10, 0x28, 0x7F, 0x80, 0xFF, 0x100, 0x1000, 0x2000, 0x2028, 0xFFFF, 0x10000, 0x10001,
                   0x7FFFFFFF, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF]


def _seeds():
    exports = sample_exports()
    many = [named(i, f"fn_{i:04}") for i in range(1, 40)] + [Export(50), Export(51, forwarder="X.#1")]
    return [
        build_pe(exports),
        build_pe(exports, pe32_plus=True),
        build_pe(exports, layout="image"),
        build_pe(many, base=1),
        build_pe([named(256, "?Foo@@YAXXZ"), Export(257), Export(258)], base=256, pe32_plus=True),
        build_pe([], dll_name="empty.dll"),
    ]


def _mutate(rng: random.Random, built) -> bytes:
    data = bytearray(built.data)
    for _ in range(rng.randint(1, 6)):
        choice = rng.random()
        if choice < 0.35 and built.offsets:
            key = rng.choice(sorted(built.offsets))
            offset = built.offsets[key] + rng.randrange(0, 44, 4)
            if offset + 4 <= len(data):
                struct.pack_into("<I", data, offset, rng.choice(INTERESTING_U32 + [rng.getrandbits(32)]))
        elif choice < 0.6 and data:
            position = rng.randrange(len(data))
            data[position] ^= 1 << rng.randrange(8)
        elif choice < 0.75 and data:
            position = rng.randrange(len(data))
            data[position] = rng.choice([0, 0xFF, 0x7F, 0x80, rng.randrange(256)])
        elif choice < 0.85:
            data = data[: rng.randrange(len(data) + 1)]
        elif choice < 0.93 and data:
            position = rng.randrange(len(data))
            data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        elif len(data) > 4:
            start = rng.randrange(len(data) - 1)
            del data[start:start + rng.randint(1, 32)]
    return bytes(data)


def _check_directory(directory) -> None:
    assert directory.number_of_functions <= MAX_EXPORT_FUNCTIONS
    assert len(directory.warnings) <= MAX_WARNINGS + 1
    previous = -1
    for entry in directory.entries:
        assert entry.ordinal >= 0 and entry.ordinal >= previous
        previous = entry.ordinal
        assert entry.name is None or (isinstance(entry.name, str) and entry.name)
        assert isinstance(entry.rva, int) and 0 <= entry.rva <= 0xFFFFFFFF
        assert entry.forwarder_name is None or entry.is_forwarder


def _parse_or_parse_error(data: bytes, layout: str):
    try:
        return parse_export_directory(data, layout=layout)
    except ParseError as exc:
        assert "internal error" not in str(exc), str(exc)
        return None


def test_fuzz_pe_export_parser_mutations():
    rng = random.Random(42)
    seeds = _seeds()
    parsed = 0
    for _ in range(3000):
        built = rng.choice(seeds)
        data = _mutate(rng, built)
        layout = built.layout if rng.random() < 0.8 else ("image" if built.layout == "file" else "file")
        directory = _parse_or_parse_error(data, layout)
        if directory is not None:
            parsed += 1
            _check_directory(directory)
            assert parse_export_directory(data, layout=layout) == directory  # deterministic
    assert parsed > 300  # the corpus keeps a good share of parseable images


def test_fuzz_pe_export_parser_random_bytes():
    rng = random.Random(42)
    for iteration in range(2000):
        size = rng.randint(0, 600)
        data = bytearray(rng.getrandbits(8) for _ in range(size))
        if iteration % 2 and size >= 0x40:
            data[0:2] = b"MZ"
            struct.pack_into("<I", data, 0x3C, rng.choice([0x40, 0x80, rng.randrange(size)]))
            lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if lfanew + 6 <= size and rng.random() < 0.7:
                data[lfanew:lfanew + 4] = b"PE\0\0"
                if lfanew + 26 <= size:
                    struct.pack_into("<H", data, lfanew + 24, rng.choice([0x10B, 0x20B]))
        for layout in ("file", "image"):
            directory = _parse_or_parse_error(bytes(data), layout)
            if directory is not None:
                _check_directory(directory)


def test_fuzz_pe_headers():
    rng = random.Random(42)
    seeds = _seeds()
    for _ in range(2000):
        data = _mutate(rng, rng.choice(seeds))
        try:
            headers = parse_pe_headers(data)
        except ParseError:
            continue
        assert len(headers.data_directories) <= 16 and len(headers.sections) <= 96


def test_fuzz_byte_reader():
    rng = random.Random(42)
    reader = ByteReader(bytes(rng.getrandbits(8) for _ in range(64)))
    for _ in range(4000):
        offset = rng.choice([rng.randint(-8, 72), rng.getrandbits(64)])
        size = rng.randint(-2, 80)
        method = rng.choice(["u8", "u16", "u32", "u64", "read", "cstring"])
        try:
            if method == "read":
                assert len(reader.read(offset, size)) == size
            elif method == "cstring":
                assert b"\0" not in reader.cstring(offset, max(size, 0))
            else:
                getattr(reader, method)(offset)
        except ParseError:
            pass


# ------------------------------------------------------------------ ordinal maps


def _random_text(rng: random.Random, length: int) -> str:
    alphabet = "abcXYZ019_?@$.#!-\\/ \t\n\"'{}[]:,é١퟿\x00\x7f"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _random_json_value(rng: random.Random, depth: int = 0):
    kind = rng.randrange(8 if depth < 5 else 5)
    if kind == 0:
        return rng.choice([None, True, False])
    if kind == 1:
        return rng.choice([0, 1, -1, 65535, 65536, 2**64, rng.randint(-10**6, 10**6)])
    if kind == 2:
        return rng.choice([0.5, 1e308, -0.0])
    if kind in (3, 4):
        return _random_text(rng, rng.randint(0, 12))
    if kind == 5:
        return [_random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_random_text(rng, rng.randint(0, 6)): _random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def _valid_document(rng: random.Random) -> MapDocument:
    tables = []
    used = set()
    for _ in range(rng.randint(1, 4)):
        module = rng.choice(["ws2_32", "mfc42", "oleaut32", "custom.lib"])
        arch = rng.choice(["any", "x86", "x64", "arm64"])
        if (module, arch) in used:
            continue
        used.add((module, arch))
        ordinals = {rng.randint(0, 65535): f"name_{rng.getrandbits(20):x}" for _ in range(rng.randint(0, 20))}
        tables.append(MapTable.create(module, arch, ordinals, rng.choice(["", "fuzz"])))
    return MapDocument.create(tables, rng.choice(["", "seed"]))


def _decode_or_parse_error(blob: bytes):
    try:
        return decode_document(blob)
    except ParseError:
        return None


def test_fuzz_map_decoder_text_mutations():
    rng = random.Random(42)
    for _ in range(2500):
        text = bytearray(encode_document(_valid_document(rng)))
        for _ in range(rng.randint(1, 8)):
            choice = rng.random()
            position = rng.randrange(len(text)) if text else 0
            if choice < 0.4 and text:
                text[position] = rng.choice(b'{}[]",:0123456789-eE.\\ ntfx\x00\xff')
            elif choice < 0.6:
                text[position:position] = rng.choice([b"{", b"[", b'"', b"\\u0000", b"NaN", b"1e999", b'"01"'])
            elif choice < 0.8 and text:
                del text[position:position + rng.randint(1, 12)]
            else:
                text = text[: rng.randrange(len(text) + 1)]
        document = _decode_or_parse_error(bytes(text))
        if document is not None:
            assert decode_document(encode_document(document)) == document


def test_fuzz_map_decoder_random_structures():
    rng = random.Random(42)
    for _ in range(2500):
        payload = _random_json_value(rng)
        if isinstance(payload, dict) and rng.random() < 0.7:
            payload["format"] = FORMAT
            payload["version"] = rng.choice([1, 1, 2, "1", True])
            payload["tables"] = [
                {rng.choice(["module", "arch", "ordinals", "source", "x"]): _random_json_value(rng, 2)
                 for _ in range(rng.randint(0, 5))} if rng.random() < 0.8 else _random_json_value(rng, 2)
                for _ in range(rng.randint(0, 3))]
            if rng.random() < 0.5 and payload["tables"] and isinstance(payload["tables"][0], dict):
                payload["tables"][0]["module"] = "m"
                payload["tables"][0]["ordinals"] = {
                    rng.choice(["1", "01", "65535", "65536", "x", ""]): rng.choice(["ok", "", 1, "a\nb"])}
        try:
            blob = json.dumps(payload, ensure_ascii=rng.random() < 0.5).encode("utf-8", "surrogatepass")
        except (TypeError, ValueError):
            continue
        document = _decode_or_parse_error(blob)
        if document is not None:
            for table in document.tables:
                assert all(0 <= o <= 65535 and is_valid_symbol_name(n) for o, n in table.ordinals)


def test_fuzz_map_decoder_gzip_mutations():
    rng = random.Random(42)
    for _ in range(2500):
        blob = bytearray(compress(encode_document(_valid_document(rng))))
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.7 and blob:
                blob[rng.randrange(len(blob))] ^= 1 << rng.randrange(8)
            else:
                blob = blob[: rng.randrange(2, len(blob) + 1)]
        _decode_or_parse_error(bytes(blob))
        try:
            gunzip_limited(bytes(blob), 4096)
        except ParseError:
            pass


def test_fuzz_gunzip_random_bytes():
    rng = random.Random(42)
    bomb = gzip.compress(b"\0" * (1 << 20))
    for _ in range(2000):
        blob = b"\x1f\x8b" + bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        _decode_or_parse_error(blob)
        try:
            gunzip_limited(blob, 1024)
        except ParseError:
            pass
    with pytest.raises(ParseError):
        gunzip_limited(bomb, 1 << 16)
    assert MAX_JSON_BYTES >= 1 << 20


# ------------------------------------------------------------------ module-definition files

_DEF_SEED = b"""; vendor SDK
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
_DEF_PIECES = [b"LIBRARY", b"NAME", b"EXPORTS", b"IMPORTS", b"SECTIONS", b"VERSION", b"DATA", b"NONAME", b"PRIVATE",
               b"CONSTANT", b"@", b"=", b"==", b'"', b"'", b";", b"\n", b"\r\n", b"\r", b" ", b"\t", b"\0", b"\xe9",
               b"\xff", b"\xef\xbb\xbf", b"\x1c", b"\xc2\x85", b"name", b"x.dll", b"@ 65535", b"@0"]


def _def_mutation(rng: random.Random, text: bytearray) -> bytearray:
    position = rng.randrange(len(text) + 1)
    choice = rng.random()
    if choice < 0.3:
        text[position:position] = rng.choice(_DEF_PIECES)
    elif choice < 0.5:
        ordinal = rng.choice([0, 1, 7, 65535, 65536, 70000, 99999, 123456, rng.randint(0, 70000)])
        entry = (b"\n " + rng.choice([b"f", b'"q q"', b"a=b", b"a == b", b"x", b"?Fn@@YAXXZ", b'"\x01"']) +
                 rng.choice([b" @", b"@", b" @ "]) + str(ordinal).encode() +
                 rng.choice([b"", b" NONAME", b" DATA", b" PRIVATE", b" BOGUS", b" ; c"]))
        text[position:position] = entry
    elif choice < 0.7 and text:
        del text[position:position + rng.randint(1, 16)]
    elif choice < 0.85 and text:
        text[min(position, len(text) - 1)] = rng.randrange(256)
    else:
        text = text[: rng.randrange(len(text) + 1)]
    return text


def test_fuzz_def_parser():
    rng = random.Random(42)
    parsed = 0
    for _ in range(2500):
        text = bytearray(_DEF_SEED)
        for _ in range(rng.randint(1, 8)):
            text = _def_mutation(rng, text)
        try:
            library, entries = parse_def(bytes(text))
        except ParseError:
            continue
        parsed += 1
        assert isinstance(library, str)
        assert all(1 <= ordinal <= 65535 and is_valid_symbol_name(name) for ordinal, name in entries.items())
        table = def_table(bytes(text), "fallback")
        assert table.arch == "any" and table.module and dict(table.ordinals) == entries
    assert parsed > 200  # the corpus keeps a good share of valid files


# ------------------------------------------------------------------ symbol names, forwarders, planner


_NAME_PIECES = ["Ordinal_", "ordinal_", "#", "!", ".", "_", "-", "__imp_", "j_", "WS2_32", "ws2_32", "MFC42", ".dll",
                "0", "1", "23", "65535", "65536", "2147483647", "-2147483648", "99999999999", " ", "\x00", "\n",
                "١", "é", "?", "@", "a", "Z"]


def test_fuzz_symbol_parser():
    rng = random.Random(42)
    for _ in range(4000):
        name = "".join(rng.choice(_NAME_PIECES) for _ in range(rng.randint(0, 8)))
        default = rng.choice(["", "ws2_32", "WS2_32.DLL", "bad\x00", None, 5])
        parsed = parse_ordinal_symbol_ex(name, default)
        if parsed is None:
            assert parse_ordinal_symbol(name, default) is None
            continue
        assert 0 <= parsed.ordinal <= 0xFFFF and parsed.ordinal == parsed.raw_value & 0xFFFF
        assert parsed.module == "" or parsed.module == parsed.module.lower()
        assert name.startswith(parsed.prefix)
        assert parse_ordinal_symbol(name, default) == (parsed.module, parsed.ordinal)


def test_fuzz_symbol_format_round_trip():
    rng = random.Random(42)
    alphabet = "abcdefXYZ0123456789_-"
    for _ in range(2000):
        stem = rng.choice("abcXYZ") + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        import_name = stem + rng.choice(["", ".dll", ".DLL", ".ocx"])
        ordinal = rng.randint(0, 65535)
        assert parse_ordinal_symbol(format_ordinal_symbol(import_name, ordinal)) == (stem.lower(), ordinal)


def test_fuzz_forwarder_parser():
    rng = random.Random(42)
    pieces = ["NTDLL", ".", "#", "23", "65536", "Rtl", "", "١", "a.b", "#x"]
    for _ in range(2000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 6)))
        forwarder = parse_forwarder(text)
        if forwarder is not None:
            assert forwarder.module and (forwarder.name is None) != (forwarder.ordinal is None)
            assert forwarder.ordinal is None or 0 <= forwarder.ordinal <= 0xFFFF


def test_fuzz_planner():
    rng = random.Random(42)
    for _ in range(2000):
        maps = {(rng.choice(["ws2_32", "mfc42", "m"]), rng.randint(0, 40)): rng.choice(["a", "b" * 4096, "?X@@Z"])
                for _ in range(rng.randint(0, 10))}
        symbols = []
        for _ in range(rng.randint(0, 12)):
            name = "".join(rng.choice(_NAME_PIECES) for _ in range(rng.randint(1, 5)))
            symbols.append(ImportSymbol(name, rng.randint(0, 0xFFFF), rng.choice(["", "m", "WS2_32"]),
                                        rng.choice([0, 0, rng.randint(1, 40)]), rng.choice(["", "x"])))
        plan = build_plan(symbols, maps)
        assert len(plan.actions) + len(plan.unresolved) + plan.ignored <= len(symbols)
        for action in plan.actions:
            assert is_valid_symbol_name(action.new_name) and action.new_name != action.old_name
            assert action.new_name.endswith(action.target)
