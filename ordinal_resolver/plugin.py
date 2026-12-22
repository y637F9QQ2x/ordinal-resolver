"""Command and setting registration, and the command implementations."""

from __future__ import annotations

import functools
import json
import os
import traceback
from typing import Any, Callable, List, Optional, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.planner import FOLDED_MODES, FOLDED_REPORT
from .core.report import count_imports, plan_markdown, plan_text, revert_markdown, revert_text

__all__ = ["LEGACY_SETTINGS_GROUP", "MENU", "SETTINGS", "SETTINGS_GROUP", "ExportTask", "ResolveTask", "RevertTask",
           "read_options", "register"]

MENU = "Ordinal Resolver"
#: Settings live in one group named after the package: ``ordinal_resolver.<setting>``.
SETTINGS_GROUP = "ordinal_resolver"
#: The group of version 1.0.1 and earlier.  Every setting is registered with its old key as an alias (the
#: settings schema property "aliases" lists deprecated keys), so values saved under ``ordinalResolver.<setting>``
#: are read as ``ordinal_resolver.<setting>`` and nobody loses a setting on upgrade.
LEGACY_SETTINGS_GROUP = "ordinalResolver"
MAP_FILTER = "Ordinal maps (*.json.gz *.json)"
DLL_FILTER = "PE images, import libraries and .def files (*.dll *.ocx *.drv *.cpl *.exe *.sys *.lib *.def)"
PDB_FILTER = "Program databases (*.pdb)"
MANGLED_TYPES_SETTING = "analysis.extractTypesFromMangledNames"

_REGISTERED = False

_NOT_PER_VIEW = ["SettingsProjectScope", "SettingsResourceScope"]


SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("mapPaths", {
        "title": "Extra ordinal maps",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": ("Map files (.json / .json.gz, as written by 'Export Ordinal Map From DLL or Import "
                        "Library...'), import libraries (.lib), module-definition files (.def), or directories "
                        "containing them. They take precedence over DLLs. No maps are bundled with Ordinal "
                        "Resolver: add the import libraries of your Windows SDK here, for example."),
        "ignore": _NOT_PER_VIEW,
    }),
    ("dllSearchPaths", {
        "title": "DLL search paths",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": ("Directories searched for the DLL of each imported module (the file name from the import "
                        "table, or <module>.dll / .drv / .ocx / ...). Its named exports are used for that module; "
                        "a DLL whose architecture differs from the view's is skipped, so System32 and SysWOW64 "
                        "can both be listed. Named-export ordinals are only right for the DLL build the sample "
                        "was linked against. Empty by default: no file is read unless configured."),
        "ignore": _NOT_PER_VIEW,
    }),
    ("searchNextToBinary", {
        "title": "Search next to the binary",
        "type": "boolean",
        "default": False,
        "description": ("Also look for the imported DLLs in the analysed file's directory and among the files of "
                        "its Binary Ninja project (after a project file attached to the import, before the DLL "
                        "search paths)."),
    }),
    ("moduleAliases", {
        "title": "Module aliases",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": ("Entries 'alias=module': imports from a renamed DLL (for example 'ws2_32_old=ws2_32') "
                        "are named with the maps and DLLs of the module it is a copy of."),
        "ignore": _NOT_PER_VIEW,
    }),
    ("applyTypes", {
        "title": "Apply types",
        "type": "boolean",
        "default": True,
        "description": ("After a rename, type the IAT slot and extern symbol: from a type library of the module "
                        "(attached when needed; Revert cannot detach it again), or from the demangled name of an "
                        "MSVC-mangled import when 'analysis.extractTypesFromMangledNames' is on. A type you set is "
                        "never replaced."),
    }),
    ("addComments", {
        "title": "Comment renamed IAT entries",
        "type": "boolean",
        "default": True,
        "description": ("Add a comment with the original placeholder, module!#ordinal, the resolved name and its "
                        "source at each renamed IAT slot."),
    }),
    ("addTags", {
        "title": "Tag unresolved imports",
        "type": "boolean",
        "default": True,
        "description": ("Tag each import that stays unresolved ('Unresolved Ordinal Import' in the Tags pane, with "
                        "the reason), so the leftovers form a work list. Tags of earlier runs are replaced."),
    }),
    ("foldedOrdinals", {
        "title": "Folded-code ordinals",
        "type": "string",
        "default": FOLDED_REPORT,
        "enum": list(FOLDED_MODES),
        "enumDescriptions": [
            "Leave the placeholder and list the candidate names in the report and tag",
            "Rename after the first candidate and note the others in the comment (all candidates share the code)",
        ],
        "description": ("A map exported from a DLL with its PDB can list several names for one ordinal when the "
                        "linker folded identical code (common in MFC), so several names are equally right. Choose "
                        "whether to report them or to pick the first."),
    }),
    ("renameMismatched", {
        "title": "Rename mismatched names",
        "type": "boolean",
        "default": False,
        "description": ("Imports by ordinal (as the file's import tables record them) that Binary Ninja already "
                        "named from a type library of another DLL build are checked against the maps, import "
                        "libraries and .def files in 'Extra ordinal maps' and listed in the report when they "
                        "disagree. Turn this on to rename them to the name in those maps as well."),
    }),
    ("autoResolve", {
        "title": "Resolve automatically",
        "type": "boolean",
        "default": False,
        "description": ("Resolve ordinal imports as soon as the initial analysis of a PE file completes. The report "
                        "is shown only when the run changed the view, not each time a database is reopened."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after resolving (a preview always shows one).",
        "ignore": _NOT_PER_VIEW,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _legacy_key(name: str) -> str:
    return f"{LEGACY_SETTINGS_GROUP}.{name}"


def _schema(name: str, props: dict) -> str:
    """The JSON schema of one setting, with the key of version 1.0.1 and earlier as its alias (migration)."""
    return json.dumps(dict(props, aliases=[_legacy_key(name)]))


def _register_settings() -> None:
    """Register the group and every setting; registering again changes nothing.

    The old ``ordinalResolver`` group is not registered (it would show every
    setting twice); its keys reach the new settings through the aliases.
    """
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if not settings.register_setting(_key(name), _schema(name, props)) and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _parse_aliases(items: Tuple[str, ...]) -> Tuple[Tuple[str, str], ...]:
    pairs = []
    for item in items:
        alias, separator, target = item.partition("=")
        if separator and alias.strip() and target.strip():
            pairs.append((alias.strip(), target.strip()))
        else:
            adapter.log("warn", f"module alias {item!r} ignored: use 'alias=module'")
    return tuple(pairs)


def read_options(bv: Any = None) -> adapter.Options:
    settings = bn.Settings()

    def value(name: str, getter: str, key: Optional[str] = None, default: Any = None) -> Any:
        full = key or _key(name)
        try:
            if settings.contains(full):
                return getattr(settings, getter)(full, bv)
        except Exception as exc:  # noqa: BLE001 - a broken setting must not break the command
            adapter.log("warn", f"setting {full} unreadable ({exc}); using its default")
        return _DEFAULTS[name] if key is None else default

    def paths(name: str) -> Tuple[str, ...]:
        items = value(name, "get_string_list")
        return tuple(item for item in (items or ()) if isinstance(item, str) and item.strip())

    folded = value("foldedOrdinals", "get_string")
    return adapter.Options(
        map_paths=paths("mapPaths"),
        dll_search_paths=paths("dllSearchPaths"),
        apply_types=bool(value("applyTypes", "get_bool")),
        add_comments=bool(value("addComments", "get_bool")),
        show_report=bool(value("showReport", "get_bool")),
        add_tags=bool(value("addTags", "get_bool")),
        folded=folded if folded in FOLDED_MODES else FOLDED_REPORT,
        module_aliases=_parse_aliases(paths("moduleAliases")),
        search_binary_location=bool(value("searchNextToBinary", "get_bool")),
        rename_mismatched=bool(value("renameMismatched", "get_bool")),
        demangled_types=bool(value("", "get_bool", MANGLED_TYPES_SETTING, True)),
    )


def _ui() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:  # noqa: BLE001
        return False


def _ask(text: str, icon: Any = None) -> bool:
    """Yes/No question in the UI; True (go ahead) when there is no UI to ask in."""
    if not _ui():
        return True
    answer = bn.show_message_box(MENU, text, bn.MessageBoxButtonSet.YesNoButtonSet,
                                 icon if icon is not None else bn.MessageBoxIcon.QuestionIcon)
    return answer == bn.MessageBoxButtonResult.YesButton


def _tell(text: str, icon: Any = None) -> None:
    """Log ``text`` and, in the UI, show it in a message box."""
    level = {bn.MessageBoxIcon.WarningIcon: "warn", bn.MessageBoxIcon.ErrorIcon: "error"}.get(icon, "info")
    adapter.log(level, text)
    if _ui():
        bn.show_message_box(MENU, text, bn.MessageBoxButtonSet.OKButtonSet,
                            icon if icon is not None else bn.MessageBoxIcon.InformationIcon)


def _failed(what: str) -> None:
    """Log the exception being handled and, in the UI, say so in a message box that points to the log.

    A background task that fails would otherwise just disappear, with the
    reason only in a Log pane that may be closed.
    """
    details = traceback.format_exc()
    adapter.log("error", f"{what} failed:\n{details}")
    if not _ui():
        return
    last = (details.strip().splitlines() or ["unknown error"])[-1]
    shown = what.replace("_", " ")
    try:
        bn.show_message_box(MENU, f"{shown[:1].upper()}{shown[1:]} failed: {last}\n\nThe Log pane (messages "
                                  f"from '{adapter.LOGGER}') has the details.",
                            bn.MessageBoxButtonSet.OKButtonSet, bn.MessageBoxIcon.ErrorIcon)
    except Exception:  # noqa: BLE001 - the log already has it
        pass


def _show(bv: Any, title: str, markdown: str, plain: str) -> None:
    try:
        bv.show_markdown_report(title, markdown, plain)
    except Exception:  # noqa: BLE001 - headless or no UI: the log has the summary
        bn.show_markdown_report(title, markdown, plain)


def _report(bv: Any, outcome: adapter.Outcome, title: str, *, dry_run: bool, options: adapter.Options) -> str:
    arguments = dict(title=title, applied=outcome.applied, sources=outcome.sources.descriptions,
                     notes=outcome.sources.notes,
                     problems=outcome.sources.errors, conflicts=outcome.sources.conflicts, dry_run=dry_run,
                     already_renamed=outcome.already_renamed, renaming_mismatches=options.rename_mismatched)
    markdown = plan_markdown(outcome.plan, **arguments)
    _show(bv, title, markdown, plan_text(outcome.plan, **arguments))
    return markdown


def _start(task: Any, what: str) -> Optional[Any]:
    """Start ``task`` unless another Ordinal Resolver task is busy with the same view."""
    busy = adapter.is_busy(task.bv)
    if busy is not None or not adapter.begin_work(task.bv, what):
        _tell(f"Ordinal Resolver is still {busy or 'busy'} in this view; wait for it to finish.",
              bn.MessageBoxIcon.WarningIcon)
        return None
    try:
        task.start()
    except BaseException:
        adapter.end_work(task.bv)
        raise
    return task


class ResolveTask(bn.BackgroundTaskThread):
    """Resolve (or preview) ordinal imports of one view in the background.

    Start it with :func:`_start`, which marks the view busy; ``run`` releases it.
    """

    def __init__(self, bv: Any, options: adapter.Options, *, dll_path: Optional[str] = None, dll_module: str = "",
                 allow_arch_mismatch: bool = False, dry_run: bool = False, offer_apply: bool = False,
                 automatic: bool = False, choose_module: bool = False) -> None:
        super().__init__(f"{MENU}: {'previewing' if dry_run else 'resolving'} ordinal imports", True)
        self.bv = bv
        self.options = options
        self.dll_path = dll_path
        self.dll_module = dll_module
        self.allow_arch_mismatch = allow_arch_mismatch
        self.dry_run = dry_run
        self.offer_apply = offer_apply
        self.automatic = automatic
        #: The file in ``dll_path`` was just chosen: read it and ask about its architecture and module first.
        self.choose_module = choose_module
        self.outcome: Optional[adapter.Outcome] = None
        self.report: Optional[str] = None
        self.follow_up: Optional["ResolveTask"] = None

    def _set_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def run(self) -> None:
        try:
            if self.choose_module and not self._choose_module():
                return
            self.outcome = adapter.resolve_view(
                self.bv, self.options, dll_path=self.dll_path, dll_module=self.dll_module,
                allow_arch_mismatch=self.allow_arch_mismatch, dry_run=self.dry_run,
                should_stop=lambda: bool(self.cancelled), progress=self._set_progress)
        except Exception:  # noqa: BLE001 - report instead of dying silently in a worker thread
            _failed("previewing ordinal imports" if self.dry_run else "resolving ordinal imports")
            return
        finally:
            adapter.end_work(self.bv)
        if self.outcome.cancelled:
            adapter.log("info", f"{'preview' if self.dry_run else 'resolve'} cancelled before the rename step; "
                                f"nothing was changed")
            return
        self._log(self.outcome)
        plan = self.outcome.plan
        if self._wants_report():
            title = f"{MENU}: preview" if self.dry_run else MENU
            self.report = _report(self.bv, self.outcome, title, dry_run=self.dry_run, options=self.options)
        if self.dry_run and self.offer_apply and plan.actions and _ui():
            imports, symbols = count_imports(plan.actions), len(plan.actions)
            if _ask(f"Apply these renames now: {imports} import(s), {symbols} symbol(s)?\n\n(One undo step; "
                    f"'Revert Resolved Names' also restores them later.)"):
                self.follow_up = _start(ResolveTask(self.bv, self.options, dll_path=self.dll_path,
                                                    dll_module=self.dll_module,
                                                    allow_arch_mismatch=self.allow_arch_mismatch), "resolving")

    def _choose_module(self) -> bool:
        """For the file chosen in "Resolve Ordinal Imports Using DLL...": check its architecture and which
        imported module it stands for, asking in the UI.  False when it cannot be used or the user said no.

        Runs in the task, not on the UI thread: it reads the chosen file and the view's import tables.
        """
        path = os.fspath(self.dll_path or "")
        name = os.path.basename(path)
        try:
            provides, source_arch = adapter.probe_source(path)
        except (OSError, ParseError) as exc:
            _tell(f"Cannot use {name}:\n{exc}", bn.MessageBoxIcon.ErrorIcon)
            return False
        arch = adapter.view_arch(self.bv)
        if source_arch and arch and source_arch != arch:
            if not _ui():
                adapter.log("warn", f"{path} is {source_arch} but the view is {arch}; it is not used")
            elif _ask(f"{name} is a {source_arch} DLL, but this view is {arch}.\n\nNamed exports are numbered "
                      f"differently on each architecture, so names taken from it may be wrong.\n\nUse it anyway?",
                      bn.MessageBoxIcon.WarningIcon):
                self.allow_arch_mismatch = True
            else:
                return False
        imported = adapter.placeholder_modules(self.bv)
        if imported and not set(provides) & set(imported):
            if _ui():
                choices = imported + ["None: use it as it is"]
                index = bn.get_choice_input(f"{name} provides {'/'.join(provides) or 'no module name'}, which "
                                            f"this view does not import by ordinal. Which imported module does it "
                                            f"stand for?", MENU, choices)
                if index is None:
                    return False
                if 0 <= index < len(imported):
                    self.dll_module = imported[index]
            else:
                adapter.log("warn", f"{path} provides {'/'.join(provides)}, which this view does not import by "
                                    f"ordinal")
        return True

    def _wants_report(self) -> bool:
        """A preview always reports; a resolve when 'Show report' is on.  An automatic resolve reports only
        when it changed the view (or failed to), so reopening a database does not bring the report back."""
        if self.dry_run:
            return True
        if not self.options.show_report:
            return False
        applied = self.outcome.applied if self.outcome is not None else None
        if not self.automatic or applied is None:
            return True
        if applied.renamed or applied.retagged or applied.errors:
            return True
        adapter.log("info", "automatic resolve: nothing new to rename, so no report is shown "
                            "(Preview Ordinal Imports shows it)")
        return False

    def _log(self, outcome: adapter.Outcome) -> None:
        for error in outcome.sources.errors:
            adapter.log("warn", error)
        plan = outcome.plan
        if outcome.applied is None:
            adapter.log("info", f"preview: {len(plan.actions)} ordinal import symbol(s) can be resolved, "
                                f"{len(plan.unresolved)} cannot")
            return
        applied = outcome.applied
        for problem in applied.errors + applied.skipped:
            adapter.log("warn", problem)
        adapter.log("info", f"renamed {applied.renamed} symbol(s), typed {applied.typed}, "
                            f"commented {applied.commented}, tagged {applied.tagged}; "
                            f"{len(plan.unresolved)} placeholder(s) unresolved"
                            + (f" (cancelled after {applied.attempted} of {len(plan.actions)})"
                               if applied.cancelled else ""))


class RevertTask(bn.BackgroundTaskThread):
    """Revert every recorded rename of one view in the background and report what happened.

    It can be cancelled between records; the records not reached stay recorded (see :func:`adapter.revert`).
    """

    def __init__(self, bv: Any) -> None:
        super().__init__(f"{MENU}: reverting resolved names", True)
        self.bv = bv
        self.result: Optional[adapter.RevertResult] = None
        self.report: Optional[str] = None

    def _set_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def run(self) -> None:
        try:
            with adapter.task_hooks(self.bv, lambda: bool(self.cancelled), self._set_progress):
                self.result = adapter.revert(self.bv)
        except Exception:  # noqa: BLE001
            _failed("reverting resolved names")
            return
        finally:
            adapter.end_work(self.bv)
        result = self.result
        for error in result.errors:
            adapter.log("warn", error)
        text = f"restored {result.restored} placeholder name(s)"
        if result.cancelled:
            text += (f" (cancelled after {result.attempted} of {result.total}; the rest stay recorded, revert "
                     f"again to finish)")
        if result.changed:
            text += f"; {result.changed} left alone because they were renamed again since"
        if result.missing:
            text += f"; {result.missing} renamed symbol(s) no longer present (undone?)"
        if result.libraries_kept:
            text += f"; type libraries left attached: {', '.join(result.libraries_kept)}"
        adapter.log("info", text)
        title = f"{MENU}: revert"
        self.report = revert_markdown(result, title=title)
        _show(self.bv, title, self.report, revert_text(result, title=title))


def _guard(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    def wrapper(*args: Any) -> Any:
        try:
            return function(*args)
        except Exception:  # noqa: BLE001 - surface the failure in the log (and the UI) with context
            _failed(function.__name__)
            return None
    return wrapper


def _is_pe_view(bv: Any) -> bool:
    return bv is not None and getattr(bv, "view_type", None) == "PE"


def _can_run(bv: Any) -> bool:
    return _is_pe_view(bv) and adapter.is_busy(bv) is None


def _has_view(bv: Any) -> bool:
    return bv is not None


def resolve_command(bv: Any) -> Optional[ResolveTask]:
    return _start(ResolveTask(bv, read_options(bv)), "resolving")


def preview_command(bv: Any) -> Optional[ResolveTask]:
    return _start(ResolveTask(bv, read_options(bv), dry_run=True, offer_apply=True), "previewing")


def resolve_with_dll_command(bv: Any) -> Optional[ResolveTask]:
    """Ask for the file on the UI thread; reading it and the view's import tables happens in the task."""
    path = bn.get_open_filename_input("DLL, import library or .def file whose ordinals name the imports",
                                      DLL_FILTER)
    if not path:
        return None
    return _start(ResolveTask(bv, read_options(bv), dll_path=os.fspath(path), choose_module=True), "resolving")


def revert_command(bv: Any) -> Optional[RevertTask]:
    records, tags = adapter.revertible(bv)
    if not records and not tags:
        _tell("Nothing to revert: Ordinal Resolver has not renamed anything in this view.")
        return None
    what = (f"Restore {records} placeholder name(s), put back the data-variable types the renames replaced, and "
            f"remove the comments and tags Ordinal Resolver added?" if records else
            f"Remove the {tags} 'Unresolved Ordinal Import' tag(s) Ordinal Resolver added?")
    if not _ask(f"{what}\n\nNames and types you changed since are left alone. This is one undo step."):
        return None
    return _start(RevertTask(bv), "reverting")


def _add_map_path(path: str) -> None:
    settings = bn.Settings()
    key = _key("mapPaths")
    current = list(settings.get_string_list(key)) if settings.contains(key) else []
    if path not in current:
        settings.set_string_list(key, current + [path], None, bn.SettingsScope.SettingsUserScope)
        adapter.log("info", f"added {path} to {key}")


def _export_message(summary: adapter.ExportSummary) -> Tuple[str, Any]:
    modules = "/".join(dict.fromkeys(summary.modules)) or "no module"
    arches = "/".join(dict.fromkeys(summary.arches)) or "any"
    text = f"Wrote {summary.entries} name(s) for {modules} ({arches}) to {summary.path}."
    if summary.candidates:
        text += f" {summary.candidates} folded-code ordinal(s) are listed with their candidate names."
    if summary.pdb:
        text += f" Ordinal-only exports were named with {os.path.basename(summary.pdb)}."
    if summary.unnamed:
        text += f" {summary.unnamed} ordinal-only export(s) have no name"
        text += "." if summary.pdb else " (export again and choose the DLL's PDB to name them)."
    if any(arch != "any" for arch in summary.arches):
        text += " The map applies only to views of that architecture."
    if summary.warnings:
        text += (f" Warning: {len(summary.warnings)} problem(s) while reading, so some ordinals may be missing:\n"
                 + "\n".join(summary.warnings))
    if summary.entries == 0:
        text += (" Warning: the map is empty. Ordinal-only exports need an import library (.lib) or the DLL's "
                 "PDB to be named.")
        return text, bn.MessageBoxIcon.WarningIcon
    if summary.warnings:
        return text, bn.MessageBoxIcon.WarningIcon
    return text, bn.MessageBoxIcon.InformationIcon


class ExportTask(bn.BackgroundTaskThread):
    """Export an ordinal map from a chosen DLL, import library or .def file in the background.

    Reading the file (and the PDB next to a DLL) and writing the map happen
    here, not on the UI thread; ``summary`` holds what was written.  It can
    be cancelled while the PDB's public symbols are read, and shows each step
    as its progress text.
    """

    def __init__(self, source: str) -> None:
        super().__init__(f"{MENU}: exporting an ordinal map", True)
        self.source = source
        self.summary: Optional[adapter.ExportSummary] = None

    def _set_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def run(self) -> None:
        try:
            self.summary = _export(self.source, should_stop=lambda: bool(self.cancelled),
                                   progress=self._set_progress)
        except Exception:  # noqa: BLE001 - report instead of dying silently in a worker thread
            _failed("exporting an ordinal map")


def export_map_command(bv: Any) -> Optional[ExportTask]:
    """Ask for the source file on the UI thread; everything else happens in an :class:`ExportTask`."""
    source = bn.get_open_filename_input("DLL, import library or .def file to export an ordinal map from",
                                        DLL_FILTER)
    if not source:
        return None
    task = ExportTask(os.fspath(source))
    task.start()
    return task


def _export(source: str, should_stop: Optional[Callable[[], bool]] = None,
            progress: Optional[Callable[[str], None]] = None) -> Optional[adapter.ExportSummary]:
    """The body of :class:`ExportTask`: PDB lookup and question, save dialog, export and the closing message."""
    name = os.path.basename(source)
    pdb: Optional[str] = None
    unnamed, codeview, found = adapter.dll_pdb_status(source)
    if unnamed and found:
        pdb = found
        adapter.log("info", f"using {found} to name the ordinal-only exports of {name}")
    elif unnamed and codeview is not None and _ui():
        if _ask(f"{name} has {unnamed} ordinal-only export(s) that its export table cannot name. Its program "
                f"database ({codeview.pdb_basename}) can name most of them.\n\nChoose the PDB now?"):
            chosen = bn.get_open_filename_input(f"PDB of {name} ({codeview.pdb_basename})", PDB_FILTER)
            pdb = os.fspath(chosen) if chosen else None
    default = os.path.splitext(name)[0] + ".json.gz"
    out = bn.get_save_filename_input("Save ordinal map", MAP_FILTER, default)
    if not out:
        return None
    out = os.fspath(out)
    try:
        summary = adapter.export_map(source, out, pdb_path=pdb, should_stop=should_stop, progress=progress)
    except (OSError, ParseError) as exc:
        if should_stop is not None and should_stop():
            adapter.log("info", f"exporting an ordinal map from {source} was cancelled; nothing was written")
            return None
        adapter.log("error", f"could not export an ordinal map from {source}: {exc}")
        bn.show_message_box(MENU, f"Could not export an ordinal map:\n{exc}", bn.MessageBoxButtonSet.OKButtonSet,
                            bn.MessageBoxIcon.ErrorIcon)
        return None
    text, icon = _export_message(summary)
    adapter.log("info", text)
    if _ui():
        answer = bn.show_message_box(MENU, text + "\n\nAdd it to 'Extra ordinal maps' so that Resolve uses it?",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, icon)
        if answer == bn.MessageBoxButtonResult.YesButton:
            _add_map_path(out)
    return summary


def _on_initial_analysis(bv: Any) -> None:
    """Initial-analysis-completion callback: resolve automatically when 'Resolve automatically' is on."""
    try:
        if not _is_pe_view(bv):
            return
        settings = bn.Settings()
        if not settings.contains(_key("autoResolve")) or not settings.get_bool(_key("autoResolve"), bv):
            return
        if adapter.is_busy(bv) is None:
            _start(ResolveTask(bv, read_options(bv), automatic=True), "resolving")
    except Exception:  # noqa: BLE001 - a callback must never raise into the core
        adapter.log("error", f"automatic resolve failed:\n{traceback.format_exc()}")


_COMMANDS: List[Tuple[str, str, Callable[..., Any], Callable[..., bool]]] = [
    ("Resolve Ordinal Imports",
     "Rename Ordinal_<dll>_<n> imports using the configured ordinal maps, import libraries and DLLs (one undo step)",
     resolve_command, _can_run),
    ("Resolve Ordinal Imports Using DLL...",
     "Rename ordinal imports using a DLL, import library or .def file you choose, ahead of the configured maps",
     resolve_with_dll_command, _can_run),
    ("Preview Ordinal Imports",
     "Report which ordinal imports can be resolved, without changing anything",
     preview_command, _can_run),
    ("Revert Resolved Names",
     "Restore the placeholders renamed by Ordinal Resolver in this view and remove its types, comments and tags",
     revert_command, _can_run),
    ("Export Ordinal Map From DLL or Import Library...",
     "Save the ordinals of a DLL (with its PDB), an import library or a .def file as a map for 'Extra ordinal maps'",
     export_map_command, _has_view),
]


def register() -> None:
    """Register settings, commands and the automatic-resolve callback once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _register_settings()
    for title, description, action, is_valid in _COMMANDS:
        bn.PluginCommand.register(f"{MENU}\\{title}", description, _guard(action), is_valid)
    view_type = getattr(bn, "BinaryViewType", None)
    add_event = getattr(view_type, "add_binaryview_initial_analysis_completion_event", None)
    if callable(add_event):
        try:
            add_event(_on_initial_analysis)
        except Exception as exc:  # noqa: BLE001 - automatic resolving is optional
            adapter.log("warn", f"automatic resolving unavailable: {exc}")
    _REGISTERED = True

