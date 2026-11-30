"""Build small, well-formed PE/PE32+ DLL images with chosen exports (test helper).

The images follow the PE/COFF specification closely enough for the Windows
loader's view of the export directory: headers, a ``.text`` section holding
the exported code, and an ``.edata`` section holding the export directory,
export address table, name pointer table (sorted), name-ordinal table
(unbiased EAT indexes), the DLL name, export names and forwarder strings.
``Built.offsets`` gives the position of every structure so tests can corrupt
precise fields.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
TEXT_RVA = 0x1000


@dataclass(frozen=True)
class Export:
    ordinal: int
    names: Tuple[str, ...] = ()  #: empty: ordinal-only (NONAME) export
    rva: Optional[int] = None  #: code RVA; default: a distinct address inside .text
    forwarder: Optional[str] = None  #: "DLL.Name" or "DLL.#n" makes the entry a forwarder


@dataclass
class Built:
    data: bytes
    layout: str
    offsets: Dict[str, int] = field(default_factory=dict)  #: positions in ``data``
    rvas: Dict[str, int] = field(default_factory=dict)
    base: int = 1
    function_count: int = 0

    def patched(self, key: str, fmt: str, value: int, delta: int = 0) -> bytes:
        """A copy of ``data`` with ``value`` packed at ``offsets[key] + delta``."""
        blob = bytearray(self.data)
        struct.pack_into(fmt, blob, self.offsets[key] + delta, value)
        return bytes(blob)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def named(ordinal: int, *names: str, rva: Optional[int] = None) -> Export:
    return Export(ordinal, tuple(names), rva)


def build_pe(exports: Iterable[Export] = (), *, dll_name: Optional[str] = "synth.dll", base: Optional[int] = None,
             pe32_plus: bool = False, machine: Optional[int] = None, layout: str = "file",
             function_count: Optional[int] = None, file_alignment: int = 0x200, section_alignment: int = 0x1000,
             with_exports: bool = True, timestamp: int = 0x12345678, edata_virtual_padding: int = 0,
             codeview: Optional[Tuple[bytes, int, str]] = None) -> Built:
    """``codeview`` = (GUID in little-endian byte order, age, PDB name) adds a debug directory with an RSDS record."""
    exports = list(exports)
    if machine is None:
        machine = IMAGE_FILE_MACHINE_AMD64 if pe32_plus else IMAGE_FILE_MACHINE_I386
    if base is None:
        base = min((e.ordinal for e in exports), default=1)
    count = function_count
    if count is None:
        count = (max(e.ordinal for e in exports) - base + 1) if exports else 0

    optional_size = 0xF0 if pe32_plus else 0xE0
    e_lfanew = 0x80
    coff = e_lfanew + 4
    opt = coff + 20
    section_table = opt + optional_size
    section_count = 2
    size_of_headers = _align(section_table + 40 * section_count, file_alignment)

    text = bytearray(b"\xCC" * 0x100)
    for index in range(min(len(text) // 0x10, 16)):
        text[index * 0x10] = 0xC3
    text_raw = size_of_headers
    text_raw_size = _align(len(text), file_alignment)
    edata_rva = _align(TEXT_RVA + len(text), section_alignment)

    # ---- export data, laid out from edata_rva
    eat = [0] * count
    name_entries: List[Tuple[bytes, int]] = []
    forwarders: Dict[int, bytes] = {}
    for position, export in enumerate(exports):
        index = export.ordinal - base
        if export.forwarder is not None:
            forwarders[index] = export.forwarder.encode()
        elif 0 <= index < count:
            eat[index] = export.rva if export.rva is not None else TEXT_RVA + (position % 16) * 0x10
        for name in export.names:
            name_entries.append((name.encode(), index))
    name_entries.sort(key=lambda item: item[0])

    blob = bytearray()
    offsets: Dict[str, int] = {}
    blob += bytes(40)
    offsets["eat"] = len(blob)
    blob += bytes(4 * count)
    offsets["name_pointers"] = len(blob)
    blob += bytes(4 * len(name_entries))
    offsets["name_ordinals"] = len(blob)
    blob += bytes(2 * len(name_entries))
    blob += bytes(-len(blob) % 4)
    dll_name_rva = 0
    if dll_name is not None:
        offsets["dll_name"] = len(blob)
        dll_name_rva = edata_rva + len(blob)
        blob += dll_name.encode() + b"\0"
    name_rvas = []
    for name, _index in name_entries:
        name_rvas.append(edata_rva + len(blob))
        blob += name + b"\0"
    for index, target in sorted(forwarders.items()):
        if 0 <= index < count:
            eat[index] = edata_rva + len(blob)
        blob += target + b"\0"
    export_size = len(blob)
    debug_rva = debug_size = 0
    debug_record_at = -1
    if codeview is not None:
        guid_le, age, pdb_name = codeview
        blob += bytes(-len(blob) % 4)
        record = b"RSDS" + guid_le + struct.pack("<I", age) + pdb_name.encode() + b"\0"
        offsets["debug_directory"] = len(blob)
        debug_rva, debug_size = edata_rva + len(blob), 28
        blob += bytes(28)
        debug_record_at = len(blob)
        blob += record
        struct.pack_into("<IIHHIIII", blob, offsets["debug_directory"], 0, timestamp, 0, 0, 2, len(record),
                         edata_rva + debug_record_at, 0)  # PointerToRawData is patched below
    struct.pack_into("<IIHHIIIIIII", blob, 0, 0, timestamp, 0, 0, dll_name_rva, base, count, len(name_entries),
                     edata_rva + offsets["eat"], edata_rva + offsets["name_pointers"] if name_entries else 0,
                     edata_rva + offsets["name_ordinals"] if name_entries else 0)
    for index, rva in enumerate(eat):
        struct.pack_into("<I", blob, offsets["eat"] + 4 * index, rva)
    for position, ((_name, index), rva) in enumerate(zip(name_entries, name_rvas)):
        struct.pack_into("<I", blob, offsets["name_pointers"] + 4 * position, rva)
        struct.pack_into("<H", blob, offsets["name_ordinals"] + 2 * position, index & 0xFFFF)

    edata_raw = text_raw + text_raw_size
    if debug_record_at >= 0:
        pointer = (edata_raw if layout == "file" else edata_rva) + debug_record_at
        struct.pack_into("<I", blob, offsets["debug_directory"] + 24, pointer)
    edata_raw_size = _align(len(blob), file_alignment)
    edata_virtual = len(blob) + edata_virtual_padding
    size_of_image = _align(edata_rva + max(edata_virtual, 1), section_alignment)

    # ---- headers
    headers = bytearray(size_of_headers)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    headers[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    characteristics = 0x2022 if pe32_plus else 0x2102
    struct.pack_into("<HHIIIHH", headers, coff, machine, section_count, timestamp, 0, 0, optional_size,
                     characteristics)
    if pe32_plus:
        struct.pack_into("<H", headers, opt, 0x20B)
        struct.pack_into("<Q", headers, opt + 24, 0x180000000)
        rva_count_offset, directories = opt + 108, opt + 112
    else:
        struct.pack_into("<H", headers, opt, 0x10B)
        struct.pack_into("<I", headers, opt + 28, 0x10000000)
        rva_count_offset, directories = opt + 92, opt + 96
    struct.pack_into("<II", headers, opt + 32, section_alignment, file_alignment)
    struct.pack_into("<II", headers, opt + 56, size_of_image, size_of_headers)
    struct.pack_into("<H", headers, opt + 68, 2)  # Subsystem: Windows GUI
    struct.pack_into("<I", headers, rva_count_offset, 16)
    if with_exports:
        struct.pack_into("<II", headers, directories, edata_rva, export_size)
    if debug_size:
        struct.pack_into("<II", headers, directories + 8 * 6, debug_rva, debug_size)
    sections = [
        (b".text", len(text), TEXT_RVA, text_raw_size, text_raw, 0x60000020),
        (b".edata", edata_virtual, edata_rva, edata_raw_size, edata_raw, 0x40000040),
    ]
    for index, (name, vsize, va, raw_size, raw_ptr, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", headers, section_table + 40 * index, name, vsize, va, raw_size, raw_ptr,
                         0, 0, 0, 0, flags)

    file_image = bytes(headers) + bytes(text) + bytes(text_raw_size - len(text)) + bytes(blob) + \
        bytes(edata_raw_size - len(blob))
    result_offsets = {
        "e_lfanew": 0x3C, "pe_signature": e_lfanew, "coff": coff, "optional": opt, "rva_count": rva_count_offset,
        "data_directories": directories, "section_table": section_table,
    }
    rvas = {"export_directory": edata_rva, "edata": edata_rva, "text": TEXT_RVA}
    for key in ("eat", "name_pointers", "name_ordinals", "dll_name"):
        if key in offsets:
            rvas[key] = edata_rva + offsets[key]
    if layout == "file":
        result_offsets["export_directory"] = edata_raw
        for key in ("eat", "name_pointers", "name_ordinals", "dll_name"):
            if key in offsets:
                result_offsets[key] = edata_raw + offsets[key]
        return Built(file_image, "file", result_offsets, rvas, base, count)
    if layout != "image":
        raise ValueError(layout)
    mapped = bytearray(size_of_image)
    mapped[:size_of_headers] = headers
    mapped[TEXT_RVA:TEXT_RVA + len(text)] = text
    mapped[edata_rva:edata_rva + len(blob)] = blob
    result_offsets["export_directory"] = edata_rva
    for key in ("eat", "name_pointers", "name_ordinals", "dll_name"):
        if key in offsets:
            result_offsets[key] = edata_rva + offsets[key]
    return Built(bytes(mapped), "image", result_offsets, rvas, base, count)


def sample_exports() -> List[Export]:
    """A mix of named, aliased, ordinal-only and forwarded exports with a gap."""
    return [
        named(1, "accept"),
        named(2, "bind"),
        Export(3),  # ordinal-only
        named(5, "send", "send_alias"),
        Export(6, ("forwarded_name",), forwarder="NTDLL.RtlAllocateHeap"),
        Export(7, (), forwarder="WS2_32.#23"),
        named(9, "htons"),
    ]


def expected_entries(exports: Sequence[Export], base: int) -> List[Tuple[Optional[str], int, bool, Optional[str]]]:
    """(name, ordinal, is_forwarder, forwarder) the parser must report, in its order."""
    rows: List[Tuple[Optional[str], int, bool, Optional[str]]] = []
    for export in sorted(exports, key=lambda e: e.ordinal):
        forwarder = export.forwarder
        is_forwarder = forwarder is not None
        if export.names:
            for name in sorted(export.names, key=str.encode):
                rows.append((name, export.ordinal, is_forwarder, forwarder))
        else:
            rows.append((None, export.ordinal, is_forwarder, forwarder))
    return rows


# ------------------------------------------------------------------ images that import (import tables)


@dataclass(frozen=True)
class Slot:
    """One IAT slot of a synthetic importer."""

    dll: str
    iat_rva: int
    ordinal: Optional[int] = None  #: None: imported by name (``name``, ``hint``)
    name: str = "Imported"
    hint: int = 0
    delayed: bool = False


IMPORTS_RVA = 0x6000  #: where the descriptors, lookup tables and names of ``build_importer`` start


def build_importer(slots: Sequence[Slot], *, pe32_plus: bool = False, image_base: Optional[int] = None,
                   no_lookup_table: bool = False, bound_iat: bool = False, old_style_delay: bool = False,
                   size_of_image: int = 0x8000) -> Built:
    """A PE (file layout) whose import and delay-load directories describe ``slots``.

    One ``.rdata`` section spans RVA 0x1000 to ``size_of_image`` and holds
    every slot; descriptors, lookup tables and names start at ``IMPORTS_RVA``.
    Each slot gets its own descriptor and two-entry lookup table, so slots of
    several DLLs may interleave.  ``no_lookup_table`` leaves OriginalFirstThunk
    zero (the IAT itself is walked, so each IAT slot is followed by a zero
    thunk when there is room); ``bound_iat`` writes pretend bound addresses into
    the IAT, as a bound image does on disk.  ``old_style_delay`` writes
    delay-load descriptors with virtual addresses (attributes 0).
    """
    size = 8 if pe32_plus else 4
    fmt = "<Q" if pe32_plus else "<I"
    flag = 1 << (8 * size - 1)
    if image_base is None:
        image_base = 0x140000000 if pe32_plus else 0x400000
    section_rva, file_alignment, section_alignment = 0x1000, 0x200, 0x1000
    image = bytearray(size_of_image)  # laid out by RVA, copied into the file below
    cursor = IMPORTS_RVA

    def put(blob: bytes) -> int:
        nonlocal cursor
        rva = cursor
        image[rva:rva + len(blob)] = blob
        cursor += len(blob) + (-len(blob) % 8)
        return rva

    normal = [s for s in slots if not s.delayed]
    delayed = [s for s in slots if s.delayed]
    descriptors_rva = put(bytes(20 * (len(normal) + 1)))
    delay_rva = put(bytes(32 * (len(delayed) + 1))) if delayed else 0
    offsets: Dict[str, int] = {"import_descriptors": descriptors_rva, "delay_descriptors": delay_rva}
    for group, table_rva, entry in ((normal, descriptors_rva, 20), (delayed, delay_rva, 32)):
        for index, slot in enumerate(group):
            if slot.ordinal is not None:
                thunk = flag | slot.ordinal
            else:
                thunk = put(struct.pack("<H", slot.hint) + slot.name.encode() + b"\0")
            lookup = put(struct.pack(fmt, thunk) + bytes(size))
            dll = put(slot.dll.encode() + b"\0")
            iat_value = (0x7FF00000 + 0x10 * index) if bound_iat else thunk
            struct.pack_into(fmt, image, slot.iat_rva, iat_value)
            if no_lookup_table and slot.iat_rva + 2 * size <= len(image) and not slot.delayed:
                following = slot.iat_rva + size
                if not any(other.iat_rva == following for other in slots):
                    struct.pack_into(fmt, image, following, 0)
            at = table_rva + entry * index
            if slot.delayed:
                base = 0 if not old_style_delay else image_base
                struct.pack_into("<IIIIIIII", image, at, 0 if old_style_delay else 1, base + dll, 0,
                                 base + slot.iat_rva, base + lookup, 0, 0, 0)
            else:
                struct.pack_into("<IIIII", image, at, 0 if no_lookup_table else lookup, 0, 0, dll, slot.iat_rva)
    if cursor > len(image):
        raise ValueError("import data does not fit the image")

    optional_size = 0xF0 if pe32_plus else 0xE0
    e_lfanew = 0x80
    coff, opt = e_lfanew + 4, e_lfanew + 24
    section_table = opt + optional_size
    size_of_headers = _align(section_table + 40, file_alignment)
    headers = bytearray(size_of_headers)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    headers[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    machine = IMAGE_FILE_MACHINE_AMD64 if pe32_plus else IMAGE_FILE_MACHINE_I386
    struct.pack_into("<HHIIIHH", headers, coff, machine, 1, 0, 0, 0, optional_size, 0x0022 if pe32_plus else 0x0102)
    if pe32_plus:
        struct.pack_into("<H", headers, opt, 0x20B)
        struct.pack_into("<Q", headers, opt + 24, image_base)
        rva_count_offset, directories = opt + 108, opt + 112
    else:
        struct.pack_into("<H", headers, opt, 0x10B)
        struct.pack_into("<I", headers, opt + 28, image_base)
        rva_count_offset, directories = opt + 92, opt + 96
    struct.pack_into("<II", headers, opt + 32, section_alignment, file_alignment)
    struct.pack_into("<II", headers, opt + 56, size_of_image, size_of_headers)
    struct.pack_into("<I", headers, rva_count_offset, 16)
    if normal:
        struct.pack_into("<II", headers, directories + 8 * 1, descriptors_rva, 20 * (len(normal) + 1))
    if delayed:
        struct.pack_into("<II", headers, directories + 8 * 13, delay_rva, 32 * (len(delayed) + 1))
    raw_size = _align(size_of_image - section_rva, file_alignment)
    struct.pack_into("<8sIIIIIIHHI", headers, section_table, b".rdata", size_of_image - section_rva, section_rva,
                     raw_size, size_of_headers, 0, 0, 0, 0, 0x40000040)
    body = bytes(image[section_rva:]) + bytes(raw_size - (size_of_image - section_rva))
    offsets["section_table"] = section_table
    offsets["data_directories"] = directories
    return Built(bytes(headers) + body, "file", offsets, {"rdata": section_rva}, 0, 0)


def rva_to_file_offset(rva: int) -> int:
    """File offset of an RVA inside the ``.rdata`` section of :func:`build_importer` (headers are 0x200 bytes)."""
    return rva - 0x1000 + 0x200
