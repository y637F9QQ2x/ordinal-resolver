import pytest

from ordinal_resolver.core.names import (
    ARCH_KEYS,
    MAX_MODULE_LENGTH,
    is_valid_symbol_name,
    loader_raw_name,
    normalize_arch,
    normalize_module_name,
)


@pytest.mark.parametrize("value,expected", [
    ("WS2_32.dll", "ws2_32"),
    ("WS2_32.DLL", "ws2_32"),
    ("ws2_32", "ws2_32"),
    ("C:\\Windows\\System32\\WS2_32.dll", "ws2_32"),
    ("/usr/lib/wine/ws2_32.dll", "ws2_32"),
    ("  comctl32.dll  ", "comctl32"),
    ("WS2_32.dll.", "ws2_32"),
    ("mscomctl.ocx", "mscomctl"),
    ("winspool.drv", "winspool"),
    ("ntoskrnl.exe", "ntoskrnl"),
    ("api-ms-win-core-synch-l1-2-0", "api-ms-win-core-synch-l1-2-0"),
    ("api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-core-synch-l1-2-0"),
    ("Contoso.Widgets", "contoso.widgets"),
    ("Contoso.Widgets.dll", "contoso.widgets"),
    (".dll", ".dll"),
    ("", ""), (".", ""), ("  ", ""), ("C:\\", ""),
    ("a" * MAX_MODULE_LENGTH, "a" * MAX_MODULE_LENGTH),
    ("a" * (MAX_MODULE_LENGTH + 1), ""),
    ("bad\x00name", ""),
    (None, ""), (5, ""), (b"ws2_32", ""),
])
def test_normalize_module_name(value, expected):
    assert normalize_module_name(value) == expected


@pytest.mark.parametrize("value,expected", [
    ("x86", "x86"), ("x86_64", "x64"), ("X64", "x64"), ("amd64", "x64"), ("aarch64", "arm64"),
    ("thumb2", "arm"), ("armv7", "arm"), ("windows-x86_64", "x64"), ("Windows-x86", "x86"),
    ("i686", "x86"), ("any", "any"), ("sparc", ""), ("", ""), (None, ""), (64, ""),
])
def test_normalize_arch(value, expected):
    assert normalize_arch(value) == expected


def test_arch_keys_normalise_to_themselves():
    assert all(normalize_arch(key) == key for key in ARCH_KEYS)


@pytest.mark.parametrize("value,expected", [
    ("socket", True), ("?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z", True), ("operator new", True),
    ("x" * 4096, True), ("x" * 4097, False), ("", False), ("a\nb", False), ("a\x00", False),
    ("\ud800", False), (None, False), (5, False),
])
def test_is_valid_symbol_name(value, expected):
    assert is_valid_symbol_name(value) is expected


@pytest.mark.parametrize("value,expected", [
    ("socket", "socket"), ("_TrackMouseEvent", "_TrackMouseEvent"), ("?Foo@@YAXXZ", "?Foo@@YAXXZ"),
    ("$x", "$x"), ("@f@8", "@f@8"), ("Zz", "Zz"), ("9lives", "_9lives"), (".text", "_.text"), ("", ""),
])
def test_loader_raw_name(value, expected):
    assert loader_raw_name(value) == expected
