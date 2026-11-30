"""Views shaped like Binary Ninja's PE loader output for imports by ordinal (test helper)."""

import binaryninja as bn
from pe_synth import Slot, build_importer

BASE = 0x400000
IAT = 0x403000
EXTERN = 0x405000
SOCKET_TYPE = bn.Type("int32_t __stdcall(int32_t af, int32_t type, int32_t protocol)",
                      "(int32_t af, int32_t type, int32_t protocol)")


def make_view(imports=(("WS2_32.dll", 23), ("WS2_32.dll", 19), ("MFC42.DLL", 1575), ("WS2_32.dll", 77)),
              arch="x86", type_libraries=None, extern_mapping=True, slots=None, importer=None):
    """A view shaped like Binary Ninja's PE loader output for imports by ordinal.

    Like the real loader, the view is backed by a Raw parent view holding a PE
    file whose import tables describe every IAT slot (``slots`` replaces the
    default description; ``importer`` passes options to ``build_importer``),
    and every IAT slot carries a relocation, so reading the view there yields
    the address of an extern symbol, not the thunk.
    """
    if type_libraries is None:
        type_libraries = [bn.TypeLibrary("ws2_32.dll", {"socket": SOCKET_TYPE})]
    wide = arch not in ("x86", "armv7", "thumb2", None)
    if slots is None:
        slots = [Slot(dll, IAT - BASE + 4 * index, ordinal) for index, (dll, ordinal) in enumerate(imports)]
        slots.append(Slot("KERNEL32.dll", IAT - BASE + 0x100, None, "CreateFileW", 0x89))
    raw = build_importer(slots, pe32_plus=wide, image_base=BASE, **(importer or {})).data
    bv = bn.BinaryView(b"\0" * 0x8000, start=BASE, arch=arch, type_libraries=type_libraries, raw=raw)
    size = 8 if wide else 4
    for index, slot in enumerate(slots):
        bv.add_relocation(BASE + slot.iat_rva, size, EXTERN + 4 * index)
    mapping = {}
    for index, (dll, ordinal) in enumerate(imports):
        stem = dll.rsplit(".", 1)[0]
        name = f"Ordinal_{stem}_{ordinal}"
        bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT + 4 * index, name,
                                     namespace=stem, ordinal=ordinal))
        bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ExternalSymbol, EXTERN + 4 * index, name,
                                     namespace=bv.external_namespace(), ordinal=ordinal))
        mapping[name] = dll
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT + 0x100, "CreateFileW",
                                 namespace="KERNEL32", ordinal=0x89))
    bv.add_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x401000, "_start"))
    if extern_mapping:
        bv.store_metadata("SymbolExternalLibraryMapping", mapping)
    return bv


def names_at(bv, kind):
    return {s.address: s.raw_name for s in bv.get_symbols_of_type(kind)}
