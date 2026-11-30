"""Build small MSF 7.00 program databases and COFF import libraries (test helper)."""

from __future__ import annotations

import struct
import uuid

MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
S_PUB32 = 0x110E
GUID = uuid.UUID("12345678-9abc-def0-1122-334455667788")


def build_msf(streams, block_size=512, nil_streams=()):
    """An MSF file holding ``streams``; indexes in ``nil_streams`` get the "nil" size 0xFFFFFFFF."""
    blocks = [b"", b"", b""]  # superblock and the two free-page maps

    def allocate(data):
        indexes = []
        for start in range(0, len(data), block_size):
            indexes.append(len(blocks))
            blocks.append(data[start:start + block_size].ljust(block_size, b"\0"))
        return indexes

    stream_blocks = [allocate(stream) for stream in streams]
    sizes = [0xFFFFFFFF if index in nil_streams else len(s) for index, s in enumerate(streams)]
    directory = struct.pack("<I", len(streams)) + b"".join(struct.pack("<I", size) for size in sizes)
    directory += b"".join(struct.pack(f"<{len(b)}I", *b) for b in stream_blocks)
    directory_blocks = allocate(directory)
    (block_map,) = allocate(struct.pack(f"<{len(directory_blocks)}I", *directory_blocks))
    blocks[0] = (MSF7_MAGIC + struct.pack("<IIIIII", block_size, 1, len(blocks), len(directory), 0,
                                          block_map)).ljust(block_size, b"\0")
    blocks[1] = blocks[2] = bytes(block_size)
    return b"".join(blocks)


def section_headers(*virtual_addresses):
    return b"".join(struct.pack("<8sIIIIIIHHI", b".s", 0x1000, va, 0x200, 0x400, 0, 0, 0, 0, 0)
                    for va in virtual_addresses)


def public(name, segment, offset, code=True):
    body = struct.pack("<IIH", 1 if code else 0, offset, segment) + name.encode() + b"\0"
    body += bytes(-(len(body) + 4) % 4)
    return struct.pack("<HH", len(body) + 2, S_PUB32) + body


def build_pdb(publics, sections=(0x1000, 0x2000), omap=None, original_sections=None, guid=GUID, age=1,
              info_age=None):
    info = struct.pack("<III", 20000404, 0, age if info_age is None else info_age) + guid.bytes_le
    slots = [0xFFFF] * 11
    streams = [b"", info, b"", None, section_headers(*sections), b"".join(publics) + struct.pack("<HH", 2, 0x0006)]
    slots[5] = 4
    if omap is not None:
        slots[4] = len(streams)
        streams.append(b"".join(struct.pack("<II", a, b) for a, b in omap))
        slots[10] = len(streams)
        streams.append(section_headers(*original_sections))
    debug_header = struct.pack("<11H", *slots)
    dbi = bytearray(64)
    struct.pack_into("<iII", dbi, 0, -1, 19990903, age)
    struct.pack_into("<H", dbi, 20, 5)  # symbol record stream
    struct.pack_into("<i", dbi, 48, len(debug_header))
    streams[3] = bytes(dbi) + debug_header
    return build_msf(streams)


def member(name: bytes, body: bytes) -> bytes:
    header = name.ljust(16) + b"0".ljust(12) + b"".ljust(6) + b"".ljust(6) + b"0".ljust(8) + \
        str(len(body)).encode().ljust(10) + b"`\n"
    assert len(header) == 60
    return header + body + (b"\n" if len(body) % 2 else b"")


def short_import(machine: int, symbol: str, dll: str, ordinal: int, name_type: int, kind: int = 0,
                 version: int = 0) -> bytes:
    strings = symbol.encode() + b"\0" + dll.encode() + b"\0"
    return struct.pack("<HHHHIIHH", 0, 0xFFFF, version, machine, 0, len(strings), ordinal,
                       (name_type << 2) | kind) + strings


def archive(*members: bytes) -> bytes:
    return b"!<arch>\n" + b"".join(members)
