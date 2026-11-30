import pytest

from ordinal_resolver.core.symbol_parser import (
    MAX_SYMBOL_INPUT,
    OrdinalSymbol,
    format_ordinal_symbol,
    parse_ordinal_symbol,
    parse_ordinal_symbol_ex,
)


@pytest.mark.parametrize("name,default,expected", [
    # Binary Ninja's PE loader: "Ordinal_" + dll name without extension + "_" + number
    ("Ordinal_WS2_32_23", "", ("ws2_32", 23)),
    ("Ordinal_ws2_32_19", "", ("ws2_32", 19)),
    ("Ordinal_MFC42_1575", "", ("mfc42", 1575)),
    ("Ordinal_OLEAUT32_2", "kernel32", ("oleaut32", 2)),  # the name's module wins over the hint
    ("Ordinal_api-ms-win-core-synch-l1-2-0_7", "", ("api-ms-win-core-synch-l1-2-0", 7)),
    ("Ordinal_Contoso.Widgets_5", "", ("contoso.widgets", 5)),
    ("Ordinal_X_12_34", "", ("x_12", 34)),
    ("Ordinal_1_23", "", ("1", 23)),
    ("Ordinal_WS2_32", "", ("ws2", 32)),  # what the loader writes for ordinal 32 of WS2.dll
    ("Ordinal_WS2_32_65559", "", ("ws2_32", 23)),  # (int)entry above 16 bits: the loader imports entry & 0xFFFF
    ("Ordinal_WS2_32_-2147483625", "", ("ws2_32", 23)),  # (int) of a 64-bit thunk can be negative
    ("Ordinal_WS2_32_023", "", ("ws2_32", 23)),
    # module-less spellings take the default module
    ("Ordinal_23", "WS2_32.dll", ("ws2_32", 23)),
    ("ordinal_23", "ws2_32", ("ws2_32", 23)),
    ("#23", "C:\\Windows\\System32\\WS2_32.DLL", ("ws2_32", 23)),
    ("#23", "", ("", 23)),
    ("#0", "m", ("m", 0)),
    ("#65535", "m", ("m", 65535)),
    # module + ordinal spellings
    ("WS2_32.#23", "", ("ws2_32", 23)),
    ("ws2_32.dll.#23", "", ("ws2_32", 23)),
    ("ws2_32#23", "", ("ws2_32", 23)),
    ("ws2_32!#23", "", ("ws2_32", 23)),
    ("ws2_32!Ordinal_23", "", ("ws2_32", 23)),
    # import decorations
    ("__imp_Ordinal_WS2_32_23", "", ("ws2_32", 23)),
    ("__imp__Ordinal_WS2_32_23", "", ("ws2_32", 23)),
    ("j_Ordinal_WS2_32_23", "", ("ws2_32", 23)),
    ("_imp_#23", "ws2_32", ("ws2_32", 23)),
])
def test_recognised(name, default, expected):
    assert parse_ordinal_symbol(name, default) == expected


@pytest.mark.parametrize("name", [
    "socket", "", "Ordinal", "Ordinal_", "Ordinal__23", "Ordinal_WS2_32_", "Ordinal_WS2_32_x23", "Ordinal_WS2",
    "Ordinal_WS2_32_99999999999", "Ordinal_WS2_32_2147483648", "Ordinal_WS2_32_-2147483649",
    "#", "#-1", "#65536", "#123456", "# 23", "#23 ", "#0x17", "#\u0661\u0662", "Ordinal_\u0661",
    "ws2_32.#", ".#23", "!#23", "ws2_32!#", "ws2_32#65536", "a#b#1", "ws2_32!Ordinal_65536",
    "Ordinal_WS2_32_23\n", "Ordinal_\x00_23", "__imp_", "j_", "Ordinal_.._5",
    "x" * (MAX_SYMBOL_INPUT + 1), "Ordinal_" + "a" * MAX_SYMBOL_INPUT + "_1",
])
def test_rejected(name):
    assert parse_ordinal_symbol(name) is None
    assert parse_ordinal_symbol(name, "ws2_32") is None


@pytest.mark.parametrize("value", [None, 23, b"Ordinal_WS2_32_23", ["#23"]])
def test_non_strings(value):
    assert parse_ordinal_symbol(value) is None


def test_extended_result():
    parsed = parse_ordinal_symbol_ex("__imp_Ordinal_WS2_32_65559")
    assert parsed == OrdinalSymbol("ws2_32", 23, "__imp_", "binja", 65559, True)
    assert parsed.masked
    plain = parse_ordinal_symbol_ex("#23", "ws2_32")
    assert plain == OrdinalSymbol("ws2_32", 23, "", "plain", 23, False) and not plain.masked
    assert parse_ordinal_symbol_ex("ws2_32!#23").style == "module-hash"
    assert parse_ordinal_symbol_ex("ws2_32!Ordinal_23").style == "module-bang"
    assert parse_ordinal_symbol_ex("ws2_32.#23").style == "module-hash"
    assert parse_ordinal_symbol_ex("#23", object()).module == ""  # unusable default: module unknown


def test_bad_default_module_is_ignored():
    assert parse_ordinal_symbol("#23", "bad\x00name") == ("", 23)
    assert parse_ordinal_symbol("Ordinal_WS2_32_23", "bad\x00name") == ("ws2_32", 23)


@pytest.mark.parametrize("import_name,ordinal,expected", [
    ("WS2_32.dll", 23, "Ordinal_WS2_32_23"),
    ("ws2_32", 19, "Ordinal_ws2_32_19"),
    ("Contoso.Widgets.dll", 5, "Ordinal_Contoso.Widgets_5"),
    ("MFC42.DLL", 0, "Ordinal_MFC42_0"),
    ("m.dll", 65535, "Ordinal_m_65535"),
])
def test_format_matches_the_pe_loader(import_name, ordinal, expected):
    assert format_ordinal_symbol(import_name, ordinal) == expected


@pytest.mark.parametrize("import_name,ordinal", [
    ("", 1), (".dll", 1), ("m", -1), ("m", 65536), ("m", True), ("m", "1"), (None, 1), ("bad\x00.dll", 1),
])
def test_format_rejects_bad_input(import_name, ordinal):
    with pytest.raises(ValueError):
        format_ordinal_symbol(import_name, ordinal)  # type: ignore[arg-type]


@pytest.mark.parametrize("import_name", ["WS2_32.dll", "ws2_32", "MFC140U.DLL", "api-ms-win-core-x-l1-1-0.dll",
                                         "Contoso.Widgets.dll", "a_1_2.dll", "ODD NAME.dll"])
def test_format_parse_round_trip(import_name):
    for ordinal in (0, 1, 23, 1575, 65535):
        name = format_ordinal_symbol(import_name, ordinal)
        stem = import_name.rsplit(".", 1)[0] if "." in import_name else import_name
        assert parse_ordinal_symbol(name) == (stem.lower(), ordinal)
