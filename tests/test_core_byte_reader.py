import pytest

from ordinal_resolver.core.byte_reader import ByteReader
from ordinal_resolver.core.errors import ParseError

DATA = bytes(range(16)) + b"abc\0def\0" + b"xyz"


def test_integer_reads_are_little_endian():
    r = ByteReader(DATA)
    assert len(r) == len(DATA)
    assert r.u8(1) == 1
    assert r.u16(0) == 0x0100
    assert r.u32(4) == 0x07060504
    assert r.u64(8) == 0x0F0E0D0C0B0A0908
    assert r.read(16, 3) == b"abc"
    assert r.data is r.data and r.data == DATA


@pytest.mark.parametrize("source", [bytearray(DATA), memoryview(DATA), memoryview(bytearray(DATA))])
def test_accepts_bytes_like_and_copies(source):
    r = ByteReader(source)
    assert r.data == DATA and isinstance(r.data, bytes)
    if isinstance(source, bytearray):
        source[0] = 0xFF
        assert r.u8(0) == 0  # the reader holds its own copy


def test_rejects_non_bytes():
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ByteReader(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("offset,size", [(-1, 1), (len(DATA), 1), (len(DATA) - 3, 4), (0, len(DATA) + 1),
                                         (2**64, 4), (0, -1)])
def test_out_of_range_reads_raise_parse_error(offset, size):
    r = ByteReader(DATA)
    assert not r.has(offset, size)
    with pytest.raises(ParseError):
        r.read(offset, size)


@pytest.mark.parametrize("method,width", [("u8", 1), ("u16", 2), ("u32", 4), ("u64", 8)])
def test_integer_reads_at_the_end(method, width):
    r = ByteReader(DATA)
    assert getattr(r, method)(len(DATA) - width) >= 0
    with pytest.raises(ParseError) as info:
        getattr(r, method)(len(DATA) - width + 1)
    assert info.value.offset == len(DATA) - width + 1


def test_has_rejects_non_integers():
    r = ByteReader(DATA)
    assert not r.has(1.5, 1)  # type: ignore[arg-type]
    assert not r.has(0, "1")  # type: ignore[arg-type]
    with pytest.raises(ParseError) as info:
        r.require("x", 1)  # type: ignore[arg-type]
    assert info.value.offset is None


def test_empty_read_is_allowed_at_the_end():
    r = ByteReader(DATA)
    assert r.read(len(DATA), 0) == b""


def test_cstring():
    r = ByteReader(DATA)
    assert r.cstring(16, 10) == b"abc"
    assert r.cstring(20, 3) == b"def"
    assert r.cstring(19, 0) == b""


def test_cstring_limits():
    r = ByteReader(DATA)
    with pytest.raises(ParseError, match="longer than 2"):
        r.cstring(16, 2)
    with pytest.raises(ParseError, match="unterminated"):
        r.cstring(24, 100)  # "xyz" runs into the end of the input
    with pytest.raises(ParseError):
        r.cstring(len(DATA), 10)
    with pytest.raises(ValueError):
        r.cstring(0, -1)


def test_parse_error_message_and_offset():
    error = ParseError("bad thing", 0x40)
    assert error.offset == 0x40 and error.message == "bad thing" and "0x40" in str(error)
    assert str(ParseError("plain")) == "plain" and ParseError("plain").offset is None
