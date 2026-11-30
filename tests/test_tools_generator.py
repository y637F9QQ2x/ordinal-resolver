"""The developer-side generator of the bundled maps (tools/gen_bundled_maps.py), on synthetic inputs."""

import argparse
import sys
from pathlib import Path

import pytest

from ordinal_resolver.core.ordinal_map import load_map_file
from pdb_synth import GUID, archive, build_pdb, member, public, short_import
from pe_synth import TEXT_RVA, Export, build_pe, named

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
try:
    import gen_bundled_maps as gen
finally:
    sys.path.pop(0)

I386, AMD64, ARM64 = 0x14C, 0x8664, 0xAA64


def library(*objects):
    return archive(*(member(f"m{i}/".encode(), obj) for i, obj in enumerate(objects)))


def fake_sdk(tmp_path):
    sdk = tmp_path / "Lib" / "10.0.99999.0"
    for arch in gen.ARCHES:
        (sdk / "um" / arch).mkdir(parents=True)
    machines = {"x86": I386, "x64": AMD64, "arm64": ARM64}
    for arch, machine in machines.items():
        prefix = "_" if arch == "x86" else ""
        suffix = "@4" if arch == "x86" else ""
        (sdk / "um" / arch / "Vendor.Lib").write_bytes(library(
            short_import(machine, f"{prefix}VendorInit{suffix}", "VENDOR.dll", 1, 0),
            short_import(machine, f"{prefix}VendorArch{arch}{suffix}", "VENDOR.dll", 2, 0),
            short_import(machine, f"{prefix}ByName{suffix}", "VENDOR.dll", 3, 1)))
        (sdk / "um" / arch / "Umbrella.lib").write_bytes(library(
            short_import(machine, f"{prefix}VendorInitAlias{suffix}", "VENDOR.dll", 1, 0),  # disagrees: own lib wins
            short_import(machine, f"{prefix}Other{suffix}", "OTHER.dll", 5, 0),
            short_import(machine, f"{prefix}OtherX{suffix}", "OTHER.dll", 6, 0)))
        (sdk / "um" / arch / "Second.lib").write_bytes(library(
            short_import(machine, f"{prefix}OtherY{suffix}", "OTHER.dll", 6, 0)))  # disagrees, no own lib: dropped
        (sdk / "um" / arch / "notes.txt").write_text("ignored")
        (sdk / "um" / arch / "Empty.lib").write_bytes(library(short_import(machine, "f", "E.dll", 1, 1)))
    return sdk


def test_scan_sdk_and_resolve_disagreements(tmp_path):
    provenance, log = [], []
    sdk = gen.scan_sdk(fake_sdk(tmp_path), provenance, log)
    assert sorted(sdk.entries) == [(m, a) for m in ("other", "vendor") for a in ("arm64", "x64", "x86")]
    assert gen.sdk_library(sdk, "vendor", "x86", log) == {1: "VendorInit", 2: "VendorArchx86"}
    assert any("libraries disagree" in line and "vendor.lib wins" in line for line in log)
    assert gen.sdk_library(sdk, "other", "x64", log) == {5: "Other"}
    assert any("ordinal 6 dropped: libraries disagree" in line for line in log)
    assert any(row.startswith("| vendor | x86 | import library `Vendor.Lib`") for row in provenance)
    assert sum("import libraries import by ordinal" in line for line in log) == 3


def test_scan_sdk_needs_every_architecture(tmp_path):
    (tmp_path / "um" / "x86").mkdir(parents=True)
    with pytest.raises(SystemExit, match="missing"):
        gen.scan_sdk(tmp_path, [], [])


def test_module_specs_discover_sdk_modules(tmp_path):
    sdk = gen.scan_sdk(fake_sdk(tmp_path), [], [])
    names = [spec.name for spec in gen.module_specs(sdk)]
    assert names[:len(gen.EXAMINED)] == [spec.name for spec in gen.EXAMINED]
    assert set(gen.MFC_LIBRARIES) <= set(names) and {"vendor", "other"} <= set(names)
    vendor = [spec for spec in gen.module_specs(sdk) if spec.name == "vendor"][0]
    assert vendor.library == "sdk" and vendor.arch_neutral and not vendor.observe_dlls and not vendor.pdb


def test_make_tables_for_architecture_neutral_modules():
    spec = gen.ModuleSpec("vendor", True, False)
    per_arch = {"x86": {1: "Init", 2: "Old"}, "x64": {1: "Init", 2: "New"}, "arm64": {1: "Init", 3: "Arm"}}
    folded = {"x86": {9: ("A", "B")}, "x64": {9: ("A", "B"), 8: ("C", "D")}, "arm64": {9: ("A", "B")}}
    tables = {t.arch: t for t in gen.make_tables(spec, per_arch, folded)}
    assert tables["any"].as_dict() == {1: "Init"} and tables["any"].candidates == ((9, ("A", "B")),)
    assert tables["x86"].as_dict() == {2: "Old"} and tables["x64"].as_dict() == {2: "New"}
    assert tables["x64"].candidates == ((8, ("C", "D")),)
    assert tables["arm64"].as_dict() == {3: "Arm"} and tables["arm64"].candidates == ()
    only_arch = gen.make_tables(spec, {"x86": {1: "A"}, "x64": {1: "B"}}, {})
    assert [t.arch for t in only_arch] == ["x86", "x64"]  # no empty "any" table
    assert [t.arch for t in gen.make_tables(spec, {"arm64": {1: "A"}}, {})] == ["any"]
    assert gen.make_tables(spec, {}, {}) == []


def test_make_tables_for_mfc_modules():
    spec = gen.ModuleSpec("mfc42", False, True)
    tables = gen.make_tables(spec, {"x86": {1: "A"}, "x64": {1: "B"}}, {"x86": {2: ("C", "D"), 1: ("E", "F")}})
    assert {t.arch: (t.as_dict(), t.candidates) for t in tables} == {
        "x86": ({1: "A"}, ((2, ("C", "D")),)), "x64": ({1: "B"}, ())}


def test_observations_keep_consistent_candidates_only():
    observations = gen.Observations(library={1: "FromLib"})
    observations.add(1, "FromSymbols", "symbols")
    observations.add(2, "Two", "export")
    observations.add(3, "Three", "symbols")
    observations.add(3, "Drei", "symbols")
    observations.add(70000, "TooHigh", "symbols")
    observations.add_folded(4, ["A", "B"])
    observations.add_folded(4, ["A", "B"])
    observations.add_folded(5, ["C", "D"])
    observations.add_folded(5, ["C", "E"])
    observations.add_folded(6, ["only"])
    observations.add_folded(2, ["X", "Y"])  # ordinal 2 has a name
    log = []
    names, candidates, origins = observations.resolve(log)
    assert names == {1: "FromLib", 2: "Two"} and candidates == {4: ("A", "B")}
    assert origins == {"import library": 1, "export": 1, "folded-code candidates": 1}
    assert any("ordinal 5: builds fold different code together" in line for line in log)
    assert any("ordinal 3 dropped" in line for line in log)


def test_bracket_resolve():
    names = {10: "Alpha", 14: "Omega"}
    # Round 1 pins 12 to Beta (Zulu sorts after Omega); round 2 then leaves Gamma for 13.
    assert gen.bracket_resolve(names, {12: ["Zulu", "Beta"], 13: ["Beta", "Gamma"]}) == {12: "Beta", 13: "Gamma"}
    # A name two ordinals would both take is given to neither.
    assert gen.bracket_resolve(names, {12: ["Zulu", "Beta"], 13: ["Beta", "Zulu"]}) == {}


def write_vendor_dll(folder, pdb_cache):
    built = build_pe([named(1, "Named"), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20),
                      Export(4, rva=TEXT_RVA + 0x30), Export(5, forwarder="USER32.Forwarded")],
                     dll_name="vendor.dll", codeview=(GUID.bytes_le, 1, "vendor.pdb"))
    dll = folder / "vendor.dll"
    dll.write_bytes(built.data)
    pdb = build_pdb([public("_Unique@0", 1, 0x10), public("Bravo", 1, 0x20), public("Alpha", 1, 0x20),
                     public("Xray", 1, 0x30), public("Yankee", 1, 0x30)], sections=(TEXT_RVA, built.rvas["edata"]))
    target = pdb_cache / "vendor.pdb" / (GUID.hex.upper() + "1")
    target.mkdir(parents=True)
    (target / "vendor.pdb").write_bytes(pdb)
    return dll


def test_observe_dll_names_and_folds(tmp_path):
    cache = tmp_path / "cache"
    dll = write_vendor_dll(tmp_path, cache)
    args = argparse.Namespace(pdb_cache=cache)
    observations, log, provenance = gen.Observations(), [], []
    gen.observe_dll(gen.ModuleSpec("vendor", False, True, bracket=True), "x86", dll, observations, args, log,
                    provenance)
    names, candidates, _origins = observations.resolve(log)
    assert names[1] == "Named" and names[2] == "Unique" and names[5] == "Forwarded"
    # Ordinals 3 and 4 lie between "Unique" (2) and "Forwarded" (5); no candidate sorts there, so the ordering
    # rule names neither and both keep their candidate names.
    assert candidates == {3: ("Bravo", "Alpha"), 4: ("Xray", "Yankee")} and 3 not in names and 4 not in names
    assert any("ordering rule named 0 of them; 2 keep their candidate names" in line for line in log)
    assert any("1 ordinal-only forwarder(s) named after their target" in line for line in log)
    assert any("symbols `vendor.pdb`" in row for row in provenance)


def test_observe_dll_requires_the_matching_pdb(tmp_path):
    dll = write_vendor_dll(tmp_path, tmp_path / "cache")
    args = argparse.Namespace(pdb_cache=tmp_path / "elsewhere")
    with pytest.raises(SystemExit, match="PDB for"):
        gen.observe_dll(gen.ModuleSpec("vendor", False, True), "x86", dll, gen.Observations(), args, [], [])
    wrong = tmp_path / "wrong"
    target = wrong / "vendor.pdb" / (GUID.hex.upper() + "1")
    target.mkdir(parents=True)
    (target / "vendor.pdb").write_bytes(build_pdb([public("x", 1, 0)], age=2))
    with pytest.raises(SystemExit, match="does not match"):
        gen.observe_dll(gen.ModuleSpec("vendor", False, True), "x86", dll, gen.Observations(),
                        argparse.Namespace(pdb_cache=wrong), [], [])


def test_read_mfc_library(tmp_path):
    (tmp_path / "x86").mkdir()
    (tmp_path / "x86" / "mfcx.lib").write_bytes(library(
        short_import(I386, "?A@@YAXXZ", "MFCX.dll", 7, 0), short_import(I386, "?B@@YAXXZ", "MFCX.dll", 7, 0)))
    args = argparse.Namespace(mfc_lib=tmp_path, mfc_lib_label="test MFC")
    log, provenance = [], []
    assert gen.read_mfc_library("mfcx", "x86", args, provenance, log) == {7: "?A@@YAXXZ"}
    assert gen.read_mfc_library("mfcx", "x64", args, provenance, log) is None
    assert any("several names for 7" in line for line in log) and "test MFC" in provenance[0]


def test_main_end_to_end(tmp_path, monkeypatch):
    sdk = fake_sdk(tmp_path)
    mfc = tmp_path / "mfc"
    for arch, machine in (("x86", I386), ("x64", AMD64)):
        (mfc / arch).mkdir(parents=True)
        (mfc / arch / "mfc140.lib").write_bytes(library(short_import(machine, f"?F{arch}@@YAXXZ", "mfc140.dll", 256, 0)))
    monkeypatch.setattr(gen, "EXAMINED", [])  # the installed DLLs and their PDBs are not needed here
    monkeypatch.setattr(gen, "MFC_LIBRARIES", ["mfc140", "mfcm140"])
    out = tmp_path / "out"
    out.mkdir()
    (out / "stale.json.gz").write_bytes(b"old")
    assert gen.main(["--pdb-cache", str(tmp_path), "--mfc-lib", str(mfc), "--sdk", str(sdk), "--out", str(out)]) == 0
    assert sorted(p.name for p in out.glob("*.json.gz")) == ["mfc140.json.gz", "other.json.gz", "vendor.json.gz"]
    vendor = load_map_file(out / "vendor.json.gz")
    assert {t.arch: t.as_dict() for t in vendor.tables} == {
        "any": {1: "VendorInit"}, "x86": {2: "VendorArchx86"}, "x64": {2: "VendorArchx64"},
        "arm64": {2: "VendorArcharm64"}}
    assert {t.arch: t.as_dict() for t in load_map_file(out / "mfc140.json.gz").tables} == {
        "x86": {256: "?Fx86@@YAXXZ"}, "x64": {256: "?Fx64@@YAXXZ"}}
    provenance = (out / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "## Contents" in provenance and "| vendor | any | 1 | 0 |" in provenance
    assert "[mfcm140]\n  nothing found; not bundled" in provenance
