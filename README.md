# Ordinal Resolver

A Binary Ninja helper that names PE imports made by ordinal.

When Binary Ninja's PE loader meets an import by ordinal that none of its type
libraries can name, it calls the import `Ordinal_<dll>_<n>`, for example
`Ordinal_WS2_32_23`. Ordinal Resolver looks such placeholders up in the
sources you give it and renames them (`Ordinal_WS2_32_23` becomes `socket`).
It reads ordinal maps, import libraries (`.lib`), module-definition files
(`.def`) and DLLs. No ordinal data is bundled with it; see
*Getting ordinal names*.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`), or
clone this repository into the Binary Ninja user plugin folder
(`Plugins > Open Plugin Folder...`) and restart Binary Ninja:

```
git clone https://github.com/y637F9QQ2x/ordinal-resolver
```

It needs Binary Ninja build 10601 or newer with Python 3, and no Python
packages beyond the standard library.

## Quick start

1. Open a PE file and let the initial analysis finish.
2. Tell the plugin where the names come from. For example, add the import
   libraries of the DLLs the file imports by ordinal (such as `ws2_32.lib`
   and `oleaut32.lib` from the `um\x86` or `um\x64` folder of your Windows
   SDK) to *Extra ordinal maps* (`Settings > Ordinal Resolver`), or add a
   folder that holds the DLLs to *DLL search paths*.
   *Resolve Ordinal Imports Using DLL...* takes one file without any setting.
3. Run **Plugins > Ordinal Resolver > Preview Ordinal Imports**. The report
   lists what would be renamed and why the rest cannot be; nothing changes
   yet. In the UI it then asks whether to apply the renames.
4. Run **Plugins > Ordinal Resolver > Resolve Ordinal Imports** (or answer
   *Yes* in step 3). All changes form one undo step.

Where the output goes:

- **The report** (a Markdown report tab): one row per import with the new
  name, its symbols (IAT, extern, thunk), the source that supplied the name
  and, after a resolve, whether it was renamed. It also lists the unresolved
  imports with the reason, problems with the configured sources, sources that
  disagree, and names Binary Ninja assigned that disagree with your ordinal
  maps. Each table shows at most 2,000 rows (200 for the disagreeing
  sources) and says how many more there are; the plain-text form of the
  report lists them all, except the disagreeing sources, which both forms
  cap at 200 rows. When the view's raw file cannot be read for its
  import tables, the report says so and why (see *Limitations*).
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
  `[ordinal-resolver] Ordinal_WS2_32_23 = ws2_32!#23 -> socket (<source>)`,
  where `<source>` is the map, import library or DLL that supplied the name.
  A comment the user wrote is never overwritten.
- Points the external location of a renamed symbol, when the view has one, at
  the resolved name, so navigation to an attached dependency follows it.
- Applies all changes as one undo step. It also records them in the view's
  metadata (`ordinal_resolver.state`, a versioned record of the renames, tags
  and attached type libraries), so **Revert Resolved Names** can undo them
  later, even after the undo history is gone. Records written by version
  1.0.1 and earlier (`ordinal_resolver.renames`, `.tags`, `.type_libraries`)
  are still read, and are moved to the new key the next time the plugin
  records a change.
- Checks imports by ordinal that Binary Ninja already named (from a type
  library of some other build of the DLL) against the maps, import libraries
  and `.def` files in *Extra ordinal maps*, and lists the ones that disagree.
  *Rename mismatched names* renames them as well. Which imports are made by
  ordinal comes from the import tables of the file the view was loaded from
  (the import lookup tables and the delay-load import tables), because the
  loader relocates every IAT slot: in the view a slot reads the address of its
  extern symbol, not the ordinal thunk.
- Leaves the view alone when a run has nothing to do: with nothing to rename
  and the tags already right, it adds no undo step and does not mark the
  database modified, so *Resolve automatically* does not change a database
  each time it is opened.

## Commands

All commands are under **Plugins > Ordinal Resolver**.

| Command | Effect |
| --- | --- |
| Resolve Ordinal Imports | Rename placeholders using the configured maps, import libraries, `.def` files and DLLs (runs in the background, can be cancelled; cancelling before the rename step changes nothing). |
| Resolve Ordinal Imports Using DLL... | The same, but the DLL, import library or `.def` file you choose comes first. A DLL of another architecture than the view needs your confirmation; a file whose module name the view does not import asks which imported module it stands for. The chosen file is read in the background. |
| Preview Ordinal Imports | Report what would be renamed, without changing the view, then offer to apply it. |
| Revert Resolved Names | After a confirmation, restore every placeholder this plugin renamed, put back the data-variable types the renames replaced, and remove its comments and tags. Names and types you changed since are left alone, and the revert report says which. Runs in the background with progress and can be cancelled between renames: what was reverted stays reverted (one undo step), and the rest stays recorded, so running it again finishes the job. Type libraries attached for typing stay attached (see *Limitations*); the revert report names them. |
| Export Ordinal Map From DLL or Import Library... | Save the ordinals of a DLL, an import library or a `.def` file as a map file and offer to add it to *Extra ordinal maps*. For a DLL with ordinal-only exports, a matching PDB next to it is used, or you are asked for one (GUID and age are checked). Runs in the background after you pick the file and shows each step as its progress. |

The first four commands are offered for PE views, one at a time per view.

## Where names come from

The sources are tried in this order; the first one that knows a
`(module, ordinal)` pair wins, and the report's *Source* column names it:

1. the file chosen in *Resolve Ordinal Imports Using DLL...*;
2. map files, import libraries and `.def` files from the *Extra ordinal maps*
   setting, in the order listed;
3. a DLL for the module: the project file that backs the view's external
   library for it, then (with *Search next to the binary*) the analysed file's
   directory and its Binary Ninja project, then the *DLL search paths*. The
   DLL is found by the import's own file name (`WINSPOOL.DRV`) or by
   `<module>` with any PE extension. A DLL whose architecture differs from the
   view's is skipped with a note, so `System32` and `SysWOW64` can both be
   listed.

When a lower-precedence source names an ordinal differently, the report lists
the disagreement under *Sources disagree*. This includes folded-code ordinals:
two different candidate lists, or a name that is not among another source's
candidates (a list is shown as its names joined by `|`). Files of *Extra
ordinal maps* are parsed once and kept in memory while they are unchanged
(same size and modification time), so later runs do not read them again. After the merge, *Module aliases*
(`ws2_32_old=ws2_32`) let a renamed DLL use the maps of the DLL it is a copy
of, and ordinal-only exports forwarded by ordinal (`WS2_32.#23`) are named
through the target module's map.

> **Caution: DLL-derived names are only right for the matching build.** The
> named exports of a Windows DLL get their ordinals from the linker, and those
> numbers can change between builds and between architectures of the same
> DLL. A DLL from *DLL search paths* or *Resolve Ordinal Imports Using DLL...*
> gives correct names only when it is the build (and architecture) the sample
> was linked against. Import libraries and `.def` files hold only ordinals
> fixed when the DLL is built, which do not move.

From a DLL the plugin takes its named exports and names its ordinal-only
exports that are forwarded by name after the target (`USER32.AppendMenuW`
gives `AppendMenuW`). It parses the export table itself: the ordinal base, the
name-ordinal table (which holds unbiased indexes), aliases, forwarders and the
section layout as the loader maps it. The parser uses bounds-checked reads and
caps (96 sections, 65,536 functions or names, 4,096-byte names). Malformed
input ends in a parse error or a warning, never in another exception; seeded
fuzz tests check this, for the import-library, `.def` and PDB readers too.
Opt-in tests compare the export and import parsers with
[pefile](https://github.com/erocarrera/pefile) on the DLLs and programs of
the machine they run on, within the safety limits that pefile applies by
design. Every test that reads the host's own Windows files (`System32`,
`SysWOW64`, the Windows SDK) is opt-in with
`ORDINAL_RESOLVER_REAL_BINARIES=1`, because those builds differ from one
machine to the next; the default run uses synthetic data only.

### Getting ordinal names

No ordinal maps are bundled with Ordinal Resolver. Ordinal-to-name tables
extracted from vendor files (import libraries, DLLs, symbol files) are not
redistributed here, because their licence terms are not clear enough to share
them. The plugin reads such files from your own installation instead:

- **Import libraries.** The import libraries of the Windows SDK (the `um\x86`,
  `um\x64` and `um\arm64` folders of the SDK's `Lib` directory) and of the
  Visual C++ MFC libraries record the ordinal of every function that is
  imported by ordinal; these ordinals are fixed when the DLL is built. Add the
  `.lib` files you need to *Extra ordinal maps*, or a folder that holds
  copies of them (at most 256 map files are read from one folder; files
  named after a module the view imports, such as `WS2_32.Lib`, are read
  first).
- **Module-definition files** with `name @ordinal` exports.
- **DLLs**, through *DLL search paths*, *Search next to the binary* or
  *Resolve Ordinal Imports Using DLL...*: their named exports, which are right
  only for the matching build (see the caution above).
- **A DLL and its PDB.** *Export Ordinal Map From DLL or Import Library...*
  names ordinal-only exports from the DLL's public symbols and writes a map
  file for *Extra ordinal maps*.

Several exports of a DLL sometimes share one address because the linker
folded identical code (common in MFC). An exported map keeps such an ordinal
with its candidate names (the `candidates` field of the map format): every
candidate is the same machine code. By default the report and the tag list
the candidates and the placeholder stays; with *Folded-code ordinals* set to
`first`, the import is renamed after the first candidate and the comment
names the others. An ordinal whose code more than 64 exports share (trivial
stubs) keeps no list.

The `any` table of a map holds what applies on every architecture; a table
for one architecture (`x86`, `x64`, `arm64`, `arm`) takes precedence over it
in views of that architecture. Import libraries give one table per DLL and
architecture. ARM64EC objects in import libraries are skipped, because they
carry EC-mangled names and their own ordinals, and an ARM64EC image is not an
arm64 view. In a view whose architecture is unknown, only the `any` tables
apply.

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
  than 8 levels deep, more objects and arrays than such a map can hold, more
  than 1,024 tables or 2,000,000 entries, and more than 16 MiB on disk or
  after decompression.

*Extra ordinal maps* also accepts COFF import libraries (`.lib`, up to
256 MiB; their import-by-ordinal objects, one table per DLL and architecture)
and module-definition files (`.def`; their `name @ordinal` exports, named
after the `LIBRARY` statement or the file name). *Export Ordinal Map From DLL
or Import Library...* converts any of these into a map file.

## Settings

The settings are in the *Ordinal Resolver* group (`Settings > Ordinal Resolver`):

| Key | Default | Meaning |
| --- | --- | --- |
| `ordinal_resolver.mapPaths` | `[]` | *Extra ordinal maps*: map files, `.lib` and `.def` files, or directories of them (up to 256 files per directory, those named after an imported module first; the report warns when more are present). |
| `ordinal_resolver.dllSearchPaths` | `[]` | *DLL search paths*: directories searched for the DLL of each imported module. The report notes directories that do not exist and modules whose DLL was not found. |
| `ordinal_resolver.searchNextToBinary` | `false` | *Search next to the binary*: also search the analysed file's directory and its Binary Ninja project. |
| `ordinal_resolver.moduleAliases` | `[]` | *Module aliases*: `alias=module` entries for renamed copies of a DLL. |
| `ordinal_resolver.applyTypes` | `true` | *Apply types*: type the IAT slot and extern symbol. |
| `ordinal_resolver.addComments` | `true` | *Comment renamed IAT entries*. |
| `ordinal_resolver.addTags` | `true` | *Tag unresolved imports*. |
| `ordinal_resolver.foldedOrdinals` | `report` | *Folded-code ordinals*: `report` or `first` (see *Getting ordinal names*). |
| `ordinal_resolver.renameMismatched` | `false` | *Rename mismatched names*: also rename imports whose existing name disagrees with *Extra ordinal maps*. |
| `ordinal_resolver.autoResolve` | `false` | *Resolve automatically* when the initial analysis of a PE file completes. The report appears only when the run changed the view (or failed to apply something), not each time a database is reopened. |
| `ordinal_resolver.showReport` | `true` | *Show report* after resolving (a preview always shows one). |

Version 1.0.1 and earlier kept these settings under `ordinalResolver.<name>`.
Each setting is registered with its old key as an alias (the `aliases`
property of Binary Ninja's settings schema). Binary Ninja then reads a value
saved under the old key as the new setting and saves it under the new key
from then on, so no setting is lost on upgrade (version 1.0.1 would not find
it again after a downgrade). *Use bundled maps*
(`ordinalResolver.useBundledMaps`) was removed together with the bundled
maps.

The plugin makes no network connections. It reads files only from the
configured paths, the analysed file's directory and project (when enabled)
and the files you pick in its dialogs. A PDB next to a DLL is looked for
under the name the DLL's debug record gives, but only inside the DLL's own
folder. It writes only the map files you save with the export command.

## Limitations

- No ordinal maps are bundled. Imports are named only from a map, an import
  library, a `.def` file or a DLL that you configure or choose. Ordinal-only
  exports cannot be named from a DLL's export table alone; export a map with
  the DLL's PDB, or use its import library.
- An import Binary Ninja already named is only checked against
  *Extra ordinal maps* (nothing is checked when that setting is empty); it is
  renamed only with *Rename mismatched names*. The check needs the view's raw
  file (a database keeps it); without one, or for a file larger than
  512 MiB (the report notes why), only an IAT slot without a relocation is
  trusted, so such imports
  are usually not checked.
- A platform type library attached to type a renamed import stays attached
  after *Revert Resolved Names*: the Binary Ninja 6.0 API offers no way to
  detach a type library. It only makes the library's types available;
  the revert report and the log name every such library.
- Import libraries in the long format (as written by MinGW's `dlltool`) are
  not read; Microsoft's tools write the short format.
- Jump thunks (`j_...`) are renamed but not typed directly: Binary Ninja
  derives a thunk's type from the typed IAT slot during the reanalysis that
  follows the rename.
- DLLs are looked up for at most 1,024 imported modules per run (in
  alphabetical order; the report notes it). Map files still cover every
  module. At most 256 map files are read from one directory of
  *Extra ordinal maps*: first the files named after a module the view
  imports (`kernel32.lib` for `KERNEL32.dll`), then the others in
  case-insensitive alphabetical order; the report warns about the rest.
- The Binary Ninja side is tested against a stand-in for the Binary Ninja
  API. Its signatures, properties and enum values, and the `aliases` settings
  property, are checked against the Binary Ninja 6.0 Python sources when
  those are installed.

## Prior art

Naming imports by ordinal is well-established work in other reverse
engineering tools and in Binary Ninja community plugins. With sincere thanks
to their authors:

- [Binary Ninja](https://binary.ninja/) by Vector 35 names imports by
  ordinal from its own type libraries wherever they know the ordinal (the
  `ordinals` metadata of a type library, which its PE loader reads). This
  plugin works on the placeholders that remain.
- [Dependency analyzer](https://github.com/shizmob/binja-depanalyzer) by Shiz
  (MIT license), listed in the Binary Ninja community plugin catalog,
  resolves imported symbol names, including imports by ordinal, from
  Microsoft module-definition (`.def`) files, IDA's IDT files and any file
  Binary Ninja can load, such as a database with renamed functions. It finds
  these files by module name in its search paths and can also carry function
  and data types over from a Binary Ninja database. The project is now hosted
  on [Codeberg](https://codeberg.org/shiz/binja-depanalyzer).
- [peutils](https://github.com/404d/peutils) by 404'd (MIT license), listed
  in the Binary Ninja community plugin catalog, resolves ordinal imports from
  the exports of a DLL that is open in another Binary Ninja view or database,
  using the names given to those exports there, and transfers the types of
  the exported functions to the imports.
- [IDA Pro](https://hex-rays.com/ida-pro) by Hex-Rays (commercial) names
  imports by ordinal with its IDS files, which hold the names and ordinal
  numbers of well-known DLL functions; Hex-Rays' idsutils build such files
  from DLLs.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) by the National
  Security Agency (Apache License 2.0) ships `.exports` files that give names
  to the ordinals of the MFC DLLs, and its `CreateExportFileForDLL` script
  writes such a file for any DLL.
- [pefile](https://github.com/erocarrera/pefile) by Ero Carrera (MIT
  license) has the `ordlookup` module with ordinal-to-name tables for
  `ws2_32`, `wsock32` and `oleaut32`; pefile is also the independent
  reference in this plugin's opt-in parser tests.
- The formats are described by Microsoft's
  [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
  specification and its reference for
  [module-definition files](https://learn.microsoft.com/en-us/cpp/build/reference/module-definition-dot-def-files),
  and the PDB and MSF formats by Microsoft's
  [microsoft-pdb](https://github.com/microsoft/microsoft-pdb) repository
  (MIT license) and the LLVM project's
  [PDB file format documentation](https://llvm.org/docs/PDB/index.html)
  (Apache License 2.0 with LLVM exception).

Ordinal Resolver is a small, independent helper that covers only part of what
these tools do. Within that scope it reads ordinal names from COFF import
libraries (`.lib`), module-definition (`.def`) files, DLLs (whose export
tables it parses itself) and a JSON map format of its own. It exports such a
map from a DLL, an import library or a `.def` file; for a DLL it can name the
ordinal-only exports from the DLL's PDB, which it uses only when the PDB's
GUID and age match the DLL. By default it tags each import that stays
unresolved, so the leftovers form a work list in the Tags pane.

No code from these projects is used; this implementation follows the public
PE/COFF, module-definition file and PDB format documentation. It bundles no
ordinal data from these projects or from Microsoft. Ordinal Resolver is not
affiliated with or endorsed by Vector 35, Hex-Rays, the National Security
Agency, Microsoft, the LLVM project, or the authors of Dependency analyzer,
peutils or pefile.

## Development

```sh
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The tests need Python 3.10 or newer and pytest; they replace Binary Ninja with
a stand-in for its Python API (`tests/fake_binaryninja`). They use synthetic
data only: PE images, import libraries and program databases built by the
tests (`tests/pe_synth.py`, `tests/pdb_synth.py`), and a small ordinal map
that the tests write (`tests/sample_maps.py`). Tests that compare against
installed Windows DLLs, the Windows SDK, `pefile` or the Binary Ninja API
sources are skipped when those are missing. The core package
(`ordinal_resolver/core`) uses only the standard library, does not import
`binaryninja` and reads no files; `ordinal_resolver/map_files.py` reads and
writes the map files. The coverage report fails below 90 % for the core.

Opt-in tests, skipped by default:

| Variable | Effect |
| --- | --- |
| `ORDINAL_RESOLVER_REAL_BINARIES=1` | Run the tests that read the host's own Windows files: DLLs and programs in `System32` and `SysWOW64` (under `SystemRoot`) and the Windows SDK import libraries (under `ProgramFiles(x86)`). |
| `ORDINAL_RESOLVER_SLOW=1` | Together with the variable above, compare the export parser with `pefile` on every DLL in `System32` and `SysWOW64`. |
| `ORDINAL_RESOLVER_PERF=1` | Also check the elapsed-time budgets of the tests that guard against slow parsing (without it those tests still run and check their results, but not the clock). |
| `BN_PYTHON_API=<dir>` | The `binaryninja` package directory of a Binary Ninja installation, for the test that checks the stand-in API against the real one. Without it the default install folders (under `LOCALAPPDATA` and `ProgramFiles`, or the macOS and Linux defaults) are tried. |

## License

MIT, see [LICENSE](LICENSE).
