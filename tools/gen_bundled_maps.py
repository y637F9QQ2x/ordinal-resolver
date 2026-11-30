"""Regenerate ordinal_resolver/core/data/*.json.gz (developer tool, Windows only, not part of the plugin).

Every name comes from a Microsoft artefact; nothing is typed in by hand.

Which modules are bundled
-------------------------
* every DLL that a Windows SDK import library (``um/x86``, ``um/x64`` and
  ``um/arm64``) imports *by ordinal* -- the module list is discovered, not
  hard-coded;
* the MFC 14 DLLs from the Visual C++ MFC import libraries (Unicode, MBCS and
  debug builds of mfc140 and mfcm140, for x86, x64 and arm64);
* msvbvm60, mfc42/mfc42u and mfc100/mfc100u/mfcm100/mfcm100u, whose DLLs and
  public symbols are examined directly (no import library is available).

Which ordinals are kept
-----------------------
Only ordinals that are meant to be imported by number are kept, because only
those are stable between builds of a DLL:

* entries an import library imports *by ordinal*;
* ordinal-only (NONAME) exports, which need an explicit ordinal in the DLL's
  ``.def`` file;
* for msvbvm60 and the MFC DLLs, whose ordinals are fixed for binary
  compatibility, also the named exports.

Other named exports of the Windows DLLs get linker-assigned ordinals that move
between builds (ws2_32 already differs between x86 and x64 above ordinal 126),
so they are left out.  ARM64EC objects of the arm64 import libraries are
skipped: they carry EC-mangled names and their own ordinals, and an ARM64EC
image is not an arm64 view.

Where the names come from (first applicable source wins)
---------------------------------------------------------
1. the import library entry (when several SDK libraries list the same DLL and
   disagree, the library named after the DLL wins; otherwise the ordinal is
   dropped);
2. the name in the DLL's export table (msvbvm60, MFC);
3. for an ordinal-only export forwarded by name, the forwarder's target name
   (``USER32.AppendMenuW``);
4. Microsoft public symbols (PDB from the symbol server) at the export's
   address, when exactly one public name is there that no other export of the
   DLL carries;
5. mfc42/mfc42u/mfc100/mfc100u only: when several public names share the
   address (identical-code folding), the single candidate that sorts
   case-insensitively between the nearest resolved neighbours.  MFC assigns
   ordinals in that order.  The rule is re-checked on every run against
   mfc140u, where the import library gives the answer (see "ordering-rule
   check" in the log); any wrong choice aborts the run.

A folded ordinal that no rule names keeps its candidate names (the
``candidates`` field of the map format): every candidate is the same code.

When two examined builds (comctl32 5.82 and 6.0) disagree about an ordinal
that no import library fixes, the ordinal is dropped.

Usage::

    python -I tools/gen_bundled_maps.py --pdb-cache DIR --mfc-lib DIR [--sdk DIR] [--out DIR]

``--pdb-cache`` holds ``<pdb>/<GUIDAGE>/<pdb>`` files (symbol-server layout,
https://msdl.microsoft.com/download/symbols/<pdb>/<GUIDAGE>/<pdb>); ``--mfc-lib``
holds ``<arch>/<module>.lib`` for x86, x64 and arm64 (``atlmfc/lib`` of the
Visual C++ MFC, MFC MBCS and MFC debug components).  The script itself reads
local files only.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
for _path in (str(ROOT), str(TOOLS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from pdbinfo import group_publics, ordinal_imports, read_codeview, read_file_version, read_pdb  # noqa: E402

from ordinal_resolver.core.import_lib import tables_from_import_library  # noqa: E402
from ordinal_resolver.core.names import is_valid_symbol_name, normalize_module_name  # noqa: E402
from ordinal_resolver.core.ordinal_map import (  # noqa: E402
    BUNDLED_SUFFIX,
    MAX_CANDIDATES,
    MapDocument,
    MapTable,
    compress,
    encode_document,
)
from ordinal_resolver.core.pdb import pdb_matches  # noqa: E402
from ordinal_resolver.core.pe_exports import parse_export_directory, parse_forwarder  # noqa: E402

ARCHES = ("x86", "x64", "arm64")
MACHINES = {"x86": 0x014C, "x64": 0x8664, "arm64": 0xAA64}
SYSTEM_DIRS = {"x64": Path(r"C:\Windows\System32"), "x86": Path(r"C:\Windows\SysWOW64")}
WINSXS = Path(r"C:\Windows\WinSxS")
DEFAULT_SDK = Path(r"C:\Program Files (x86)\Windows Kits\10\Lib")


@dataclass
class ModuleSpec:
    name: str
    arch_neutral: bool  #: C API: same ordinal -> same name on every architecture unless the builds differ
    named_exports: bool  #: keep named exports too (their ordinals are fixed for this DLL)
    library: str = ""  #: "sdk", "mfc" or ""
    pdb: bool = True  #: examine the DLL's public symbols
    bracket: bool = False
    side_by_side: bool = False
    observe_dlls: bool = True  #: examine the installed DLLs (x86 and x64)


#: Modules examined beyond their import library (or that have none).
EXAMINED = [
    ModuleSpec("ws2_32", True, False, library="sdk"),
    ModuleSpec("wsock32", True, False, library="sdk"),
    ModuleSpec("oleaut32", True, False, library="sdk"),
    ModuleSpec("comctl32", True, False, library="sdk", side_by_side=True),
    ModuleSpec("shlwapi", True, False, library="sdk"),
    ModuleSpec("msvbvm60", True, True, pdb=False),
    ModuleSpec("mfc42", False, True, bracket=True),
    ModuleSpec("mfc42u", False, True, bracket=True),
    ModuleSpec("mfc100", False, True, bracket=True),
    ModuleSpec("mfc100u", False, True, bracket=True),
    ModuleSpec("mfcm100", False, True),
    ModuleSpec("mfcm100u", False, True),
    ModuleSpec("mfc140u", False, True, library="mfc"),
]
#: MFC 14 DLLs named from their import libraries alone (the libraries cover every export).
MFC_LIBRARIES = ["mfc140", "mfc140d", "mfc140ud", "mfcm140", "mfcm140d", "mfcm140u", "mfcm140ud"]


@dataclass
class Observations:
    """Names seen for each ordinal of one module/architecture, per source."""

    library: Dict[int, str] = field(default_factory=dict)
    seen: Dict[int, Dict[str, Set[str]]] = field(default_factory=dict)
    folded: Dict[int, List[Tuple[str, ...]]] = field(default_factory=dict)

    def add(self, ordinal: int, name: str, origin: str) -> None:
        if is_valid_symbol_name(name) and 0 <= ordinal <= 0xFFFF:
            self.seen.setdefault(ordinal, {}).setdefault(name, set()).add(origin)

    def add_folded(self, ordinal: int, candidates: List[str]) -> None:
        names = tuple(dict.fromkeys(n for n in candidates if is_valid_symbol_name(n)))
        if 2 <= len(names) <= MAX_CANDIDATES:
            self.folded.setdefault(ordinal, []).append(names)

    def resolve(self, log: List[str]) -> Tuple[Dict[int, str], Dict[int, Tuple[str, ...]], Dict[str, int]]:
        result: Dict[int, str] = {}
        origins: Dict[str, int] = {}
        dropped = 0
        for ordinal in sorted(set(self.library) | set(self.seen)):
            names = dict(self.seen.get(ordinal, {}))
            plain = {n for n in names if not n.startswith("?")}
            for name in list(names):
                # The same function seen with C and with C++ linkage in two builds.
                if name.startswith("?") and any(name.startswith(f"?{p}@@") for p in plain):
                    del names[name]
            if ordinal in self.library:
                result[ordinal] = self.library[ordinal]
                origins["import library"] = origins.get("import library", 0) + 1
                others = sorted(n for n in names if n != self.library[ordinal])
                if others:
                    log.append(f"    ordinal {ordinal}: import library says {self.library[ordinal]!r}, "
                               f"binaries also show {others}")
            elif len(names) == 1:
                (name, sources), = names.items()
                result[ordinal] = name
                key = "+".join(sorted(sources))
                origins[key] = origins.get(key, 0) + 1
            else:
                dropped += 1
                log.append(f"    ordinal {ordinal} dropped, builds disagree: {sorted(names)}")
        if dropped:
            log.append(f"    {dropped} ordinal(s) dropped because the examined builds disagree")
        candidates: Dict[int, Tuple[str, ...]] = {}
        for ordinal, lists in sorted(self.folded.items()):
            if ordinal in result:
                continue
            if len(set(lists)) == 1:
                candidates[ordinal] = lists[0]
            else:
                log.append(f"    ordinal {ordinal}: builds fold different code together; no candidates kept")
        if candidates:
            origins["folded-code candidates"] = len(candidates)
        return result, candidates, origins


def latest_side_by_side(arch: str) -> Optional[Path]:
    prefix = "amd64_" if arch == "x64" else "x86_"
    best: Tuple[Tuple[int, ...], Optional[Path]] = ((), None)
    for entry in WINSXS.glob(f"{prefix}microsoft.windows.common-controls_6595b64144ccf1df_6.0.*"):
        try:
            version = tuple(int(part) for part in entry.name.split("_")[3].split("."))
        except (IndexError, ValueError):
            continue
        dll = entry / "comctl32.dll"
        if dll.is_file() and version > best[0]:
            best = (version, dll)
    return best[1]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pdb_path(cache: Path, data: bytes) -> Optional[Path]:
    codeview = read_codeview(data)
    if codeview is None:
        return None
    for name in (codeview.pdb_basename, codeview.pdb_basename.lower(), codeview.pdb_basename.upper()):
        candidate = cache / name / codeview.signature / codeview.pdb_basename
        if candidate.is_file():
            return candidate
    return None


def bracket_resolve(names: Dict[int, str], ambiguous: Dict[int, List[str]]) -> Dict[int, str]:
    """Folded ordinals whose resolved neighbours pin the candidate down (see module docstring)."""
    resolved = dict(names)
    added: Dict[int, str] = {}
    for _round in range(8):
        anchors = sorted(resolved)
        used = set(resolved.values())
        chosen: Dict[int, str] = {}
        for ordinal, candidates in sorted(ambiguous.items()):
            if ordinal in resolved:
                continue
            index = bisect.bisect_left(anchors, ordinal)
            low = resolved[anchors[index - 1]].lower() if index > 0 else None
            high = resolved[anchors[index]].lower() if index < len(anchors) else None
            fits = [name for name in candidates if name not in used
                    and (low is None or low <= name.lower()) and (high is None or name.lower() <= high)]
            if len(fits) == 1:
                chosen[ordinal] = fits[0]
        counts: Dict[str, int] = {}
        for name in chosen.values():
            counts[name] = counts.get(name, 0) + 1
        chosen = {ordinal: name for ordinal, name in chosen.items() if counts[name] == 1}
        if not chosen:
            break
        resolved.update(chosen)
        added.update(chosen)
    return added


def observe_dll(spec: ModuleSpec, arch: str, dll: Path, observations: Observations, args: argparse.Namespace,
                log: List[str], provenance: List[str]) -> None:
    data = dll.read_bytes()
    directory = parse_export_directory(data)
    version = read_file_version(data) or "?"
    provenance.append(f"| {spec.name} | {arch} | `{dll}` | {version} | `{sha256(dll)[:16]}` |")
    named = directory.names_by_ordinal()
    noname = [e for e in directory.entries if e.name is None and e.ordinal not in named]
    log.append(f"  {dll} v{version}: {len(named)} named ordinal(s), {len(noname)} ordinal-only")
    local: Dict[int, str] = {}
    if spec.named_exports:
        for ordinal, name in sorted(named.items()):
            local[ordinal] = name
            observations.add(ordinal, name, "export")
    forwarded = 0
    for entry in noname:
        target = parse_forwarder(entry.forwarder_name) if entry.is_forwarder else None
        if target is not None and target.name:
            local[entry.ordinal] = target.name
            observations.add(entry.ordinal, target.name, "forwarder target")
            forwarded += 1
    if forwarded:
        log.append(f"    {forwarded} ordinal-only forwarder(s) named after their target")
    if not spec.pdb:
        return
    pdb = pdb_path(args.pdb_cache, data)
    codeview = read_codeview(data)
    if pdb is None or codeview is None:
        raise SystemExit(f"PDB for {dll} missing from {args.pdb_cache}")
    info = read_pdb(pdb.read_bytes())
    if not pdb_matches(codeview, info):
        raise SystemExit(f"{pdb} does not match {dll}")
    provenance.append(f"| {spec.name} | {arch} | symbols `{pdb.name}` | {codeview.signature} | `{sha256(pdb)[:16]}` |")
    by_rva = group_publics(list(info.publics), MACHINES[arch])
    exported_names = set(named.values())
    ambiguous: Dict[int, List[str]] = {}
    unique = 0
    for entry in noname:
        if entry.is_forwarder or entry.ordinal in local:
            continue
        candidates = [name for name in by_rva.get(entry.rva, []) if name not in exported_names]
        if len(candidates) == 1:
            local[entry.ordinal] = candidates[0]
            observations.add(entry.ordinal, candidates[0], "symbols")
            unique += 1
        elif len(candidates) > 1:
            ambiguous[entry.ordinal] = candidates
    log.append(f"    symbols named {unique} ordinal-only export(s); {len(ambiguous)} share their address")
    if spec.library == "mfc" and observations.library and ambiguous:
        # Ground truth available: measure how the ordering rule would have done without the library.
        trial = bracket_resolve(dict(local), ambiguous)
        wrong = sum(1 for ordinal, name in trial.items() if observations.library.get(ordinal) != name)
        log.append(f"    ordering-rule check against the import library: {len(trial)} chosen, {wrong} wrong")
        if wrong:
            raise SystemExit(f"{spec.name}/{arch}: the ordering rule contradicts the import library")
    added: Dict[int, str] = {}
    if spec.bracket and ambiguous:
        anchors = {o: n for o, n in local.items()}
        for ordinal, name in observations.library.items():
            anchors.setdefault(ordinal, name)
        added = bracket_resolve(anchors, ambiguous)
        for ordinal, name in added.items():
            observations.add(ordinal, name, "symbols+order")
        log.append(f"    ordering rule named {len(added)} of them; {len(ambiguous) - len(added)} keep their "
                   f"candidate names")
    for ordinal, candidates in ambiguous.items():
        if ordinal not in added:
            observations.add_folded(ordinal, candidates)


@dataclass
class SdkLibraries:
    """Import-by-ordinal entries of every Windows SDK import library, per (module, arch)."""

    entries: Dict[Tuple[str, str], Dict[int, Dict[str, Set[str]]]] = field(default_factory=dict)
    files: Dict[Tuple[str, str], Set[Path]] = field(default_factory=dict)


def scan_sdk(sdk: Path, provenance: List[str], log: List[str]) -> SdkLibraries:
    result = SdkLibraries()
    for arch in ARCHES:
        folder = sdk / "um" / arch
        if not folder.is_dir():
            raise SystemExit(f"{folder} missing")
        count = 0
        for path in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
            if path.suffix.lower() != ".lib" or not path.is_file():
                continue
            tables = tables_from_import_library(path.read_bytes())
            tables = [t for t in tables if t.arch == arch]
            if not tables:
                continue
            count += 1
            provenance.append(f"| {', '.join(t.module for t in tables)} | {arch} | import library `{path.name}` "
                              f"(Windows SDK {sdk.name}) | {sum(len(t) for t in tables)} by-ordinal entries | "
                              f"`{sha256(path)[:16]}` |")
            for table in tables:
                key = (table.module, arch)
                result.files.setdefault(key, set()).add(path)
                bucket = result.entries.setdefault(key, {})
                for ordinal, name in table.ordinals:
                    bucket.setdefault(ordinal, {}).setdefault(name, set()).add(path.stem.lower())
        log.append(f"  Windows SDK {sdk.name} um/{arch}: {count} import libraries import by ordinal")
    return result


def sdk_library(sdk: SdkLibraries, module: str, arch: str, log: List[str]) -> Dict[int, str]:
    result: Dict[int, str] = {}
    for ordinal, names in sorted(sdk.entries.get((module, arch), {}).items()):
        if len(names) == 1:
            result[ordinal] = next(iter(names))
            continue
        own = [name for name, libraries in names.items() if module in libraries]
        if len(own) == 1:
            result[ordinal] = own[0]
            log.append(f"    {module}/{arch} ordinal {ordinal}: libraries disagree {sorted(names)}; "
                       f"{module}.lib wins")
        else:
            log.append(f"    {module}/{arch} ordinal {ordinal} dropped: libraries disagree {sorted(names)}")
    return result


def read_mfc_library(name: str, arch: str, args: argparse.Namespace, provenance: List[str],
                     log: List[str]) -> Optional[Dict[int, str]]:
    path = args.mfc_lib / arch / f"{name}.lib"
    if not path.is_file():
        return None
    table = ordinal_imports(path.read_bytes()).get(MACHINES[arch], {})
    provenance.append(f"| {name} | {arch} | import library `{path.name}` ({args.mfc_lib_label}) | "
                      f"{len(table)} by-ordinal entries | `{sha256(path)[:16]}` |")
    log.append(f"  {path.name} ({args.mfc_lib_label}, {arch}): {len(table)} import-by-ordinal entries")
    for ordinal, names in table.items():
        if len(names) > 1:
            log.append(f"    library lists several names for {ordinal}: {names}; using {names[0]!r}")
    return {ordinal: names[0] for ordinal, names in table.items() if is_valid_symbol_name(names[0])}


def build_module(spec: ModuleSpec, args: argparse.Namespace, sdk: SdkLibraries, provenance: List[str],
                 log: List[str]) -> List[MapTable]:
    per_arch: Dict[str, Dict[int, str]] = {}
    folded: Dict[str, Dict[int, Tuple[str, ...]]] = {}
    for arch in ARCHES:
        library: Optional[Dict[int, str]] = None
        if spec.library == "sdk":
            library = sdk_library(sdk, spec.name, arch, log) or None
            if library:
                log.append(f"  SDK import libraries ({arch}): {len(library)} import-by-ordinal entries from "
                           + ", ".join(sorted(p.name for p in sdk.files[(spec.name, arch)])))
        elif spec.library == "mfc":
            library = read_mfc_library(spec.name, arch, args, provenance, log)
        dlls: List[Path] = []
        if spec.observe_dlls and arch in SYSTEM_DIRS:
            dlls = [SYSTEM_DIRS[arch] / f"{spec.name}.dll"]
            if spec.side_by_side:
                sxs = latest_side_by_side(arch)
                if sxs is not None:
                    dlls.insert(0, sxs)
            dlls = [dll for dll in dlls if dll.is_file()]
        if not dlls and not library:
            continue
        observations = Observations(library=library or {})
        for dll in dlls:
            observe_dll(spec, arch, dll, observations, args, log, provenance)
        if spec.library == "mfc" and dlls:
            for ordinal, names in observations.seen.items():
                if ordinal not in observations.library:
                    raise SystemExit(f"{spec.name}/{arch}: ordinal {ordinal} missing from the import library")
                if any(name != observations.library[ordinal] for name in names):
                    raise SystemExit(f"{spec.name}/{arch}: symbols contradict the import library at {ordinal}")
        names, candidates, origins = observations.resolve(log)
        log.append(f"  => {spec.name}/{arch}: {len(names)} ordinals {dict(sorted(origins.items()))}")
        per_arch[arch] = names
        folded[arch] = candidates
    return make_tables(spec, per_arch, folded)


def make_tables(spec: ModuleSpec, per_arch: Dict[str, Dict[int, str]],
                folded: Dict[str, Dict[int, Tuple[str, ...]]]) -> List[MapTable]:
    """One "any" table for architecture-neutral modules (plus what differs per architecture), else one per arch.

    The "any" table holds what the x86 and x64 data agree on (or the only one of them that exists); arm64,
    which has only import-library data, gets a table of what differs from it.
    """
    source = "Microsoft import libraries, export tables and public symbols; see PROVENANCE.md"
    tables: List[MapTable] = []
    if not per_arch:
        return tables
    if spec.arch_neutral:
        primary = [arch for arch in ("x86", "x64") if arch in per_arch] or [next(iter(per_arch))]
        common = dict(per_arch[primary[0]])
        common_folded = dict(folded.get(primary[0], {}))
        for arch in primary[1:]:
            common = {o: n for o, n in common.items() if per_arch[arch].get(o) == n}
            common_folded = {o: c for o, c in common_folded.items() if folded.get(arch, {}).get(o) == c}
        common_folded = {o: c for o, c in common_folded.items() if o not in common}
        if common or common_folded:
            tables.append(MapTable.create(spec.name, "any", common, source, common_folded))
        for arch in ARCHES:
            if arch not in per_arch:
                continue
            extra = {o: n for o, n in per_arch[arch].items() if common.get(o) != n}
            extra_folded = {o: c for o, c in folded.get(arch, {}).items()
                            if common_folded.get(o) != c and o not in extra and o not in common}
            if extra or extra_folded:
                tables.append(MapTable.create(spec.name, arch, extra, source, extra_folded))
    else:
        for arch, names in sorted(per_arch.items()):
            tables.append(MapTable.create(spec.name, arch, names, source,
                                          {o: c for o, c in folded.get(arch, {}).items() if o not in names}))
    return tables


def module_specs(sdk: SdkLibraries) -> List[ModuleSpec]:
    """The examined modules, the MFC 14 libraries and every other module an SDK library imports by ordinal."""
    specs = list(EXAMINED)
    known = {spec.name for spec in specs}
    for name in MFC_LIBRARIES:
        specs.append(ModuleSpec(name, False, True, library="mfc", pdb=False, observe_dlls=False))
        known.add(name)
    for module in sorted({module for module, _arch in sdk.entries}):
        if module not in known and normalize_module_name(module) == module:
            specs.append(ModuleSpec(module, True, False, library="sdk", pdb=False, observe_dlls=False))
            known.add(module)
    return specs


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the bundled ordinal maps.")
    parser.add_argument("--pdb-cache", type=Path, required=True)
    parser.add_argument("--mfc-lib", type=Path, required=True)
    parser.add_argument("--mfc-lib-label", default="Visual C++ MFC packages",
                        help="where the MFC import libraries came from (recorded in PROVENANCE.md)")
    parser.add_argument("--sdk", type=Path, default=None, help="Windows Kits 10 Lib/<version> directory")
    parser.add_argument("--out", type=Path, default=ROOT / "ordinal_resolver" / "core" / "data")
    args = parser.parse_args(argv)
    if args.sdk is None:
        versions = sorted((p for p in DEFAULT_SDK.iterdir() if p.name.startswith("10.")),
                          key=lambda p: tuple(int(x) for x in p.name.split(".")))
        args.sdk = versions[-1]
    args.out.mkdir(parents=True, exist_ok=True)
    provenance = ["| Module | Arch | Input | Version / details | SHA-256 (first 16 hex) |",
                  "| --- | --- | --- | --- | --- |"]
    log: List[str] = ["[Windows SDK]"]
    sdk = scan_sdk(args.sdk, provenance, log)
    summary = ["| Module | Table | Ordinals | Folded-code candidates |", "| --- | --- | --- | --- |"]
    blobs: List[Tuple[str, bytes]] = []
    # mfc140u first: its ordering-rule check must pass before the other MFC maps rely on that rule.
    specs = sorted(module_specs(sdk), key=lambda s: (s.name != "mfc140u", s.name))
    for spec in specs:
        log.append(f"[{spec.name}]")
        tables = build_module(spec, args, sdk, provenance, log)
        if not tables:
            log.append("  nothing found; not bundled")
            continue
        document = MapDocument.create(tables, f"{spec.name}: bundled ordinal map (see PROVENANCE.md)")
        blob = compress(encode_document(document))
        blobs.append((spec.name, blob))
        for table in document.tables:
            summary.append(f"| {table.module} | {table.arch} | {len(table)} | {len(table.candidates)} |")
        log.append(f"  {spec.name}{BUNDLED_SUFFIX} ({len(blob)} bytes): "
                   + ", ".join(f"{t.arch}={len(t)}" + (f"+{len(t.candidates)} folded" if t.candidates else "")
                               for t in document.tables))
    for stale in args.out.glob(f"*{BUNDLED_SUFFIX}"):
        stale.unlink()
    for name, blob in blobs:
        (args.out / f"{name}{BUNDLED_SUFFIX}").write_bytes(blob)
    print("\n".join(log))
    doc = (__doc__ or "").split("Usage::", 1)[0].strip()
    text = ["# Provenance of the bundled ordinal maps", "",
            "Generated by `tools/gen_bundled_maps.py`; do not edit the `.json.gz` files by hand.", "",
            "```text", doc, "```", "", "## Inputs", "", *provenance, "", "## Contents", "", *summary, "",
            "## Generator log", "", "```text", *log, "```", ""]
    (args.out / "PROVENANCE.md").write_text("\n".join(text), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
