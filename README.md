# Ordinal Resolver

A Binary Ninja helper that names PE imports made by ordinal.

When Binary Ninja's PE loader meets an import by ordinal that none of its type
libraries can name, it calls the import `Ordinal_<dll>_<n>`, for example
`Ordinal_WS2_32_23`. Ordinal Resolver looks such placeholders up in ordinal
maps and renames them (`Ordinal_WS2_32_23` becomes `socket`). It ships maps
for 98 DLLs, built from Microsoft import libraries and symbols, and can read
your own DLLs, import libraries (`.lib`) and module-definition files (`.def`).

## Quick start

1. Open a PE file and let the initial analysis finish.
2. Run **Plugins > Ordinal Resolver > Preview Ordinal Imports**. The report
   lists what would be renamed and why the rest cannot be; nothing changes
   yet. In the UI it then asks whether to apply the renames.
3. Run **Plugins > Ordinal Resolver > Resolve Ordinal Imports** (or answer
   *Yes* in step 2). All changes form one undo step.

Where the output goes:

- **The report** (a Markdown report tab): one row per import with the new
  name, its symbols (IAT, extern, thunk), the source that supplied the name
  and, after a resolve, whether it was renamed. It also lists the unresolved
  imports with the reason, problems with the configured sources, sources that
  disagree, and names Binary Ninja assigned that disagree with the bundled
  maps.
- **The Tags pane**: every import that stays unresolved gets an
  *Unresolved Ordinal Import* tag at its IAT slot, with the reason, so the
  leftovers form a work list. A later run replaces these tags when they
  change.
- **The Log**, under the *Ordinal Resolver* logger: a one-line summary and
  every warning. When a command fails, a message box says so (in the UI) and
  the log has the details.

## What it does

- Finds the placeholder symbols in the view: the IAT slot (`ImportAddressSymbol`)
  and the extern-section symbol (`ExternalSymbol`) that the loader creates for
  each import, plus imported-function, imported-data and function symbols
  (such as jump thunks) that carry a placeholder name. Besides the loader's
  spelling it also understands `Ordinal_<n>`, `#<n>`, `<dll>.#<n>`,
  `<dll>#<n>`, `<dll>!#<n>` and the prefixes `__imp_`, `__imp__`, `_imp_`,
  `_imp__` and `j_`. For spellings without a DLL name, the symbol's namespace,
  the loader's import-library metadata or the view's external locations supply
  the DLL.
- Renames each one by defining a user symbol with the same symbol type,
  address, namespace, binding and ordinal. MSVC-mangled names (MFC) get a
  demangled short name, as the loader gives its own imports (also after a
  `j_` or `__imp_` prefix), and the mangled name is kept as the raw name.
- Applies a type (on by default). The IAT slot gets a pointer to the type and
  the extern symbol the type itself. The type comes from a type library of the
  module (a platform type library that defines the name is attached when the
  view does not use it yet; the report names it), or, for an MSVC-mangled
  name, from the demangled name when *analysis.extractTypesFromMangledNames*
  is on, as the loader does. A data variable the user already typed is left
  alone.
- Adds a comment at each renamed IAT slot (on by default), for example
  `[ordinal-resolver] Ordinal_WS2_32_23 = ws2_32!#23 -> socket (bundled)`. A
  comment the user wrote is never overwritten.
- Points the external location of a renamed symbol, when the view has one, at
  the resolved name, so navigation to an attached dependency follows it.
- Applies all changes as one undo step. It also records them in the view's
  metadata (`ordinal_resolver.renames`), so **Revert Resolved Names** can undo
  them later, even after the undo history is gone.
- Checks imports by ordinal that Binary Ninja already named (from a type
  library of some other build of the DLL) against the bundled maps, and lists
  the ones that disagree. *Rename mismatched names* renames them as well.
  Which imports are made by ordinal comes from the import tables of the file
  the view was loaded from (the import lookup tables and the delay-load
  import tables), because the loader relocates every IAT slot: in the view a
  slot reads the address of its extern symbol, not the ordinal thunk.
- Leaves the view alone when a run has nothing to do: with nothing to rename
  and the tags already right, it adds no undo step and does not mark the
  database modified, so *Resolve automatically* does not change a database
  each time it is opened.

## Commands

All commands are under **Plugins > Ordinal Resolver**.

| Command | Effect |
| --- | --- |
| Resolve Ordinal Imports | Rename placeholders using the configured and bundled maps (runs in the background, can be cancelled). |
| Resolve Ordinal Imports Using DLL... | The same, but the DLL, import library or `.def` file you choose comes first. A DLL of another architecture than the view needs your confirmation; a file whose module name the view does not import asks which imported module it stands for. |
| Preview Ordinal Imports | Report what would be renamed, without changing the view, then offer to apply it. |
| Revert Resolved Names | After a confirmation, restore every placeholder this plugin renamed, put back the data-variable types the renames replaced, and remove its comments and tags. Names and types you changed since are left alone, and the revert report says which. Type libraries attached for typing stay attached (see *Limitations*); the revert report names them. |
| Export Ordinal Map From DLL or Import Library... | Save the ordinals of a DLL, an import library or a `.def` file as a map file and offer to add it to *Extra ordinal maps*. For a DLL with ordinal-only exports, a matching PDB next to it is used, or you are asked for one (GUID and age are checked). |

The first four commands are offered for PE views, one at a time per view.

## Where names come from

The sources are tried in this order; the first one that knows a
`(module, ordinal)` pair wins, and the report's *Source* column names it:

1. the file chosen in *Resolve Ordinal Imports Using DLL...*;
2. map files, import libraries and `.def` files from the *Extra ordinal maps*
   setting;
3. a DLL for the module: the project file that backs the view's external
   library for it, then (with *Search next to the binary*) the analysed file's
   directory and its Binary Ninja project, then the *DLL search paths*. The
   DLL is found by the import's own file name (`WINSPOOL.DRV`) or by
   `<module>` with any PE extension. A DLL whose architecture differs from the
   view's is skipped with a note, so `System32` and `SysWOW64` can both be
   listed;
4. the bundled maps.

When a lower-precedence source names an ordinal differently, the report lists
the disagreement under *Sources disagree*. After the merge, *Module aliases*
(`ws2_32_old=ws2_32`) let a renamed DLL use the maps of the DLL it is a copy
of, and ordinal-only exports forwarded by ordinal (`WS2_32.#23`) are named
through the target module's map.

> **Caution: DLL-derived names are only right for the matching build.** The
> named exports of a Windows DLL get their ordinals from the linker, and those
> numbers change between builds and between architectures (ws2_32 x86 and x64
> already disagree above ordinal 126). A DLL from *DLL search paths* or
> *Resolve Ordinal Imports Using DLL...* gives correct names only when it is
> the build (and architecture) the sample was linked against. Import
> libraries, `.def` files and the bundled maps hold only ordinals fixed at
> build time, which do not move.

From a DLL the plugin takes its named exports and names its ordinal-only
exports that are forwarded by name after the target (`USER32.AppendMenuW`
gives `AppendMenuW`). It parses the export table itself: the ordinal base, the
name-ordinal table (which holds unbiased indexes), aliases, forwarders and the
section layout as the loader maps it. The parser uses bounds-checked reads and
caps (96 sections, 65,536 functions or names, 4,096-byte names). Malformed
input ends in a parse error or a warning, never in another exception; seeded
fuzz tests check this, for the import-library, `.def` and PDB readers too. On
the 5,929 DLLs in `System32` and `SysWOW64` of the development machine it
agrees with `pefile`, except where pefile's own safety limits apply. Those
limits shorten names beyond 512 bytes and stop listing after 8,192 entries or
more than ten exports of one address, which cuts off the large MFC DLLs. The
comparison is an opt-in test (`ORDINAL_RESOLVER_SLOW=1`); a shorter one
checks twelve DLLs. Every test that reads the host's own Windows files
(`System32`, `SysWOW64`, the Windows SDK) is opt-in with
`ORDINAL_RESOLVER_REAL_BINARIES=1`, because those builds differ from one
machine to the next; the default run uses synthetic PE images only.

### Bundled maps

The maps only hold ordinals meant to be imported by number, because only
those are stable from one build of a DLL to the next: the entries an import
library imports by ordinal, and ordinal-only exports. msvbvm60 and the MFC
DLLs also keep their named exports, since their ordinals are fixed for binary
compatibility. The other named exports of the Windows DLLs get
linker-assigned ordinals that move between builds, so they are not bundled.
For example:

- ws2_32: 1 `accept`, 3 `closesocket`, 4 `connect`, 9 `htons`, 16 `recv`,
  19 `send`, 23 `socket`, 115 `WSAStartup`, 116 `WSACleanup`
- oleaut32: 2 `SysAllocString`, 6 `SysFreeString`, 9 `VariantClear`
- comctl32: 17 `InitCommonControls`, 410 `SetWindowSubclass`
- odbc32: 1 `SQLAllocConnect`; wldap32: the whole LDAP API
- msvbvm60: 595 `rtcMsgBox`
- mfc42 (x86): 1575 `?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z`

Examined DLLs (import library, export table and public symbols):

| Module | Table | Ordinals | Built from |
| --- | --- | --- | --- |
| comctl32 | any | 97 | `comctl32.lib` (57) and public symbols of comctl32 5.82 and 6.10 (40) |
| mfc100 | x64 | 12,732 | public symbols of mfc100.dll 10.0.30319.1 (x64 only on the build machine) (+455 folded) |
| mfc100u | x64 | 12,821 | public symbols of mfc100u.dll 10.0.30319.1 (x64 only on the build machine) (+447 folded) |
| mfc140u | x86 / x64 / arm64 | 14,482 / 14,103 / 14,103 | `mfc140u.lib` 14.51.36244 (x86, x64, arm64), which covers every export of mfc140u.dll |
| mfc42 | x86 / x64 | 6,054 / 6,181 | public symbols and the 6 / 8 named exports of mfc42.dll 6.6.8063.0 (+346 / 335 folded) |
| mfc42u | x86 / x64 | 6,079 / 6,231 | public symbols and the 6 / 8 named exports of mfc42u.dll 6.6.8063.0 (+318 / 274 folded) |
| mfcm100 | x64 | 23 | public symbols of mfcm100.dll 10.0.30319.1 |
| mfcm100u | x64 | 23 | public symbols of mfcm100u.dll 10.0.30319.1 |
| msvbvm60 | any | 635 | export table of msvbvm60.dll 6.0.98.48 |
| oleaut32 | any | 398 | `oleaut32.lib` (394) and public symbols for 4 ordinal-only exports |
| shlwapi | any / x86 / x64 | 461 / 2 / 3 | SDK import libraries (154, including the OneCore umbrella libraries), names of ordinal-only forwarders (178 to 179), public symbols (130 to 132) |
| ws2_32 | any | 48 | `ws2_32.lib` (Windows SDK 10.0.28000.0), import-by-ordinal entries |
| wsock32 | any | 74 | `wsock32.lib`, import-by-ordinal entries |

MFC 14 (Unicode, MBCS and debug builds), from the import libraries of the
Visual C++ MFC packages, which cover every export:

| Module | Table | Ordinals | Built from |
| --- | --- | --- | --- |
| mfc140 | x86 / x64 / arm64 | 14,396 / 14,022 / 14,022 | `mfc140.lib` 14.51.36244, import-by-ordinal entries |
| mfc140d | x86 / x64 / arm64 | 16,939 / 16,529 / 16,529 | `mfc140d.lib` 14.51.36244, import-by-ordinal entries |
| mfc140ud | x86 / x64 / arm64 | 17,074 / 16,659 / 16,659 | `mfc140ud.lib` 14.51.36244, import-by-ordinal entries |
| mfcm140 | x86 / x64 | 23 / 23 | `mfcm140.lib` 14.51.36244, import-by-ordinal entries |
| mfcm140d | x86 / x64 | 30 / 29 | `mfcm140d.lib` 14.51.36244, import-by-ordinal entries |
| mfcm140u | x86 / x64 | 23 / 23 | `mfcm140u.lib` 14.51.36244, import-by-ordinal entries |
| mfcm140ud | x86 / x64 | 30 / 29 | `mfcm140ud.lib` 14.51.36244, import-by-ordinal entries |

<details>
<summary>The 78 DLLs discovered from the Windows SDK 10.0.28000.0 import libraries (um/x86, um/x64, um/arm64)</summary>

| Module | Table | Ordinals |
| --- | --- | --- |
| aclui | any | 6 |
| activeds | any | 27 |
| api-ms-win-dx-d3dkmt-l1-1-0 | any | 1 |
| api-ms-win-dx-d3dkmt-l1-1-3 | any | 1 |
| api-ms-win-dx-d3dkmt-l1-1-4 | any | 1 |
| api-ms-win-shcore-path-l1-1-0 | any | 4 |
| api-ms-win-shcore-scaling-l1-1-1 | any | 1 |
| api-ms-win-shell-shdirectory-l1-1-0 | any | 3 |
| apphelp | any | 1 |
| cabinet | any | 26 |
| certadm | any / x86 / x64 / arm64 | 27 / 12 / 12 / 12 |
| chakra | any | 2 |
| comsvcs | any | 2 |
| crypt32 | any | 2 |
| cscdll | any | 18 |
| d2d1 | any | 13 |
| d3d12 | any | 2 |
| d3d9 | any | 2 |
| dcomp | any | 6 |
| devmgr | any | 23 |
| directml | any | 2 |
| dnsperf | any | 3 |
| dsound | any | 10 |
| dssec | any | 4 |
| dsuiext | any | 33 |
| dwmapi | any | 1 |
| faultrep | any | 2 |
| gameinput | any | 1 |
| gpedit | any | 4 |
| hlink | any | 28 |
| hrtfapo | any | 5 |
| icm32 | any | 21 |
| input | any | 11 |
| isolatedwindowsenvironmentutils | any / x86 / x64 | 3 / 4 / 4 |
| mapi32 | any / x86 / x64 / arm64 | 112 / 20 / 1 / 1 |
| mciole32 | any | 8 |
| mdmregistration | x86 / x64 / arm64 | 1 / 1 / 1 |
| mmdevapi | any | 33 |
| mscms | any / x86 / x64 / arm64 | 19 / 2 / 2 / 2 |
| msi | any | 290 |
| msv1_0 | any | 2 |
| msvfw32 | any | 1 |
| nddeapi | any | 28 |
| ntlanman | any / x86 / x64 / arm64 | 17 / 3 / 3 / 3 |
| odbc32 | any | 155 |
| odbcbcp | any | 28 |
| ole32 | any | 6 |
| olecli32 | any | 178 |
| oledlg | any | 12 |
| olepro32 | any | 7 |
| olesvr32 | any | 23 |
| prntvpt | any | 11 |
| profapi | any | 17 |
| propsys | any | 3 |
| rasuser | x86 / x64 / arm64 | 5 / 5 / 5 |
| scarddlg | any | 5 |
| sfc | any | 9 |
| shell32 | any | 154 |
| twain_32 | any | 5 |
| twinapi | any | 3 |
| ualapi | any / x86 / x64 / arm64 | 3 / 3 / 3 / 3 |
| urlmon | x86 / x64 / arm64 | 1 / 1 / 1 |
| user32 | any / x86 / x64 / arm64 | 20 / 1 / 1 / 1 |
| userenv | any | 20 |
| uxtheme | any | 7 |
| wcmapi | any | 3 |
| windows.ui | any | 2 |
| wininet | any | 28 |
| winspool | any / x86 / x64 / arm64 | 29 / 13 / 13 / 13 |
| wldap32 | any | 245 |
| wldp | any / x86 / x64 / arm64 | 15 / 10 / 10 / 10 |
| wsnmp32 | any | 49 |
| xaudio2_8 | any / x86 | 7 / 4 |
| xaudio2_9 | any | 10 |
| xinput1_4 | any | 8 |
| xolehlp | any / x86 / x64 / arm64 | 2 / 3 / 3 / 3 |
| xpsdocumenttargetprint | x86 / x64 / arm64 | 1 / 1 / 1 |
| xpsprint | x86 / x64 / arm64 | 2 / 2 / 2 |

</details>

The `any` table holds what x86 and x64 agree on; a table for one
architecture holds what differs on it. arm64 data comes from the arm64 import
libraries only. ARM64EC objects in those libraries are skipped, because they
carry EC-mangled names and their own ordinals, and an ARM64EC image is not an
arm64 view. In a view whose architecture is unknown, only the `any` tables
apply.

The MFC tables are per architecture, because x86, x64 and arm64 MFC builds
number their exports differently. In mfc42, mfc42u, mfc100 and mfc100u,
several exports sometimes share one address because the linker folded
identical code. Such an ordinal is named only when exactly one candidate
sorts, case-insensitively, between its resolved neighbours, which is the
order in which MFC assigns ordinals. The generator checks this rule against
`mfc140u.lib` on every run; on the current data it chose 3,878 names there
with no wrong choice. A folded ordinal that the rule cannot name keeps its
candidate names (the *folded* counts above): every candidate is the same
machine code. By default the report and the tag list the candidates and the
placeholder stays; with *Folded-code ordinals* set to `first`, the import is
renamed after the first candidate and the comment names the others. An
ordinal whose code more than 64 exports share (trivial stubs) keeps no list.

`ordinal_resolver/core/data/PROVENANCE.md` lists every input (file versions,
PDB signatures, SHA-256 prefixes) and the generator log.
`tools/gen_bundled_maps.py` rebuilds the maps on Windows from those inputs.

## Map file format

Map files are UTF-8 JSON, optionally gzip-compressed (`.json.gz`):

```json
{
  "format": "ordinal-resolver-map",
  "version": 1,
  "source": "optional free text",
  "tables": [
    {"module": "ws2_32", "arch": "any", "ordinals": {"19": "send", "23": "socket"}},
    {"module": "mfc42", "arch": "x86", "ordinals": {"1575": "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"},
     "candidates": {"300": ["?NameA@@YAXXZ", "?NameB@@YAXXZ"]}}
  ]
}
```

- `module` is compared case-insensitively, without its path or `.dll`-style
  extension.
- `arch` is `any`, `x86`, `x64`, `arm64` or `arm`. It defaults to `any`, and
  an architecture-specific table takes precedence over `any`.
- Ordinal keys are decimal numbers from 0 to 65535 without leading zeros.
  Names must be printable and at most 4,096 characters long.
- `candidates` is optional: for ordinals without a name, 2 to 64 distinct
  names that share the ordinal's code.
- Loading is strict. It rejects duplicate keys or tables, JSON nested more
  than 8 levels deep, more than 1,024 tables or 2,000,000 entries, more than
  16 MiB on disk, and more than 64 MiB after decompression.

*Extra ordinal maps* also accepts COFF import libraries (`.lib`, up to
256 MiB; their import-by-ordinal objects, one table per DLL and architecture)
and module-definition files (`.def`; their `name @ordinal` exports, named
after the `LIBRARY` statement or the file name). *Export Ordinal Map From DLL
or Import Library...* converts any of these into a map file.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `ordinalResolver.useBundledMaps` | `true` | Use the bundled maps (lowest precedence). |
| `ordinalResolver.mapPaths` | `[]` | Map files, `.lib` and `.def` files, or directories of them (up to 256 files per directory; the report warns when more are present). |
| `ordinalResolver.dllSearchPaths` | `[]` | Directories searched for the DLL of each imported module. The report notes directories that do not exist and modules whose DLL was not found. |
| `ordinalResolver.searchNextToBinary` | `false` | Also search the analysed file's directory and its Binary Ninja project. |
| `ordinalResolver.moduleAliases` | `[]` | `alias=module` entries for renamed copies of a DLL. |
| `ordinalResolver.applyTypes` | `true` | Type the IAT slot and extern symbol. |
| `ordinalResolver.addComments` | `true` | Comment renamed IAT slots. |
| `ordinalResolver.addTags` | `true` | Tag unresolved imports. |
| `ordinalResolver.foldedOrdinals` | `report` | `report` or `first` (see *Bundled maps*). |
| `ordinalResolver.renameMismatched` | `false` | Also rename imports whose existing name disagrees with the bundled maps. |
| `ordinalResolver.autoResolve` | `false` | Resolve automatically when the initial analysis of a PE file completes. The report appears only when the run changed the view (or failed to apply something), not each time a database is reopened. |
| `ordinalResolver.showReport` | `true` | Show the report after resolving (a preview always shows one). |

The plugin makes no network connections. It reads files only from the bundled
data, the configured paths, the analysed file's directory and project (when
enabled) and the files you pick in its dialogs.

## Limitations

- An import Binary Ninja already named is only checked against the bundled
  maps; it is renamed only with *Rename mismatched names*. The check needs the
  view's raw file (a database keeps it); without one, or for a file larger
  than 512 MiB, only an IAT slot without a relocation is trusted, so such
  imports are usually not checked.
- A platform type library attached to type a renamed import stays attached
  after *Revert Resolved Names*: the Binary Ninja 6.0 API offers no way to
  detach a type library. It only makes the library's types available;
  the revert report and the log name every such library.
- The bundled maps reflect the builds listed in `PROVENANCE.md`. A DLL that is
  not bundled needs a map file, an import library, a `.def` file, a DLL search
  path or the *Using DLL...* command. Ordinal-only exports cannot be named
  from a DLL's export table alone; export a map with the DLL's PDB, or use its
  import library.
- mfc40.dll and mfc40u.dll (MFC 4.x) are not bundled: Microsoft publishes no
  symbols for them and no import library of MFC 4.x is available.
- Import libraries in the long format (as written by MinGW's `dlltool`) are
  not read; Microsoft's tools write the short format.
- Jump thunks (`j_...`) are renamed but not typed directly: Binary Ninja
  derives a thunk's type from the typed IAT slot during the reanalysis that
  follows the rename.
- The Binary Ninja side is tested against a stand-in for the Binary Ninja
  API. Its signatures, properties and enum values are checked against the
  Binary Ninja 6.0 Python sources when those are installed.

## Development

```sh
python -m pytest tests/
```

The tests need Python 3.10 or newer and pytest. Tests that compare against
installed Windows DLLs, the Windows SDK, `pefile` or the Binary Ninja API
sources are skipped when those are missing. The core package
(`ordinal_resolver/core`) uses only the standard library and does not import
`binaryninja`.

## License

MIT License. Copyright (c) 2026 Kazuma Matsumoto. See `LICENSE`.
