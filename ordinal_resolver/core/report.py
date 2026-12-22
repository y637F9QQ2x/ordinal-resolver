"""Human-readable summaries of a rename plan, of applying it and of reverting it (Markdown and plain text).

Binary Ninja's loader creates two or three symbols per import (the IAT slot,
the extern symbol and sometimes a jump thunk), so the reports group the
symbols of one import, ``(module, ordinal)``, into one row.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .ordinal_map import Conflict
from .planner import FIXABLE_REASONS, Mismatch, RenameAction, RenamePlan, Unresolved
from .results import STATUS_RENAMED, ApplyResult, RevertResult, action_key

__all__ = [
    "COMMENT_PREFIX",
    "ImportRow",
    "KIND_LABELS",
    "MAX_COMMENT_LENGTH",
    "MAX_CONFLICT_ROWS",
    "MAX_REPORT_ROWS",
    "UnresolvedRow",
    "comment_for",
    "count_imports",
    "group_actions",
    "group_unresolved",
    "plan_markdown",
    "plan_text",
    "revert_markdown",
    "revert_text",
    "tag_text",
]

#: Every comment written by the plugin starts with this, so it can recognise (and remove) its own.
COMMENT_PREFIX = "[ordinal-resolver]"
MAX_COMMENT_LENGTH = 1024
MAX_CONFLICT_ROWS = 200
#: Rows per Markdown table (renamed, unresolved, mismatched); the plain-text report lists every row.
MAX_REPORT_ROWS = 2000
KIND_LABELS = MappingProxyType({
    "ImportAddressSymbol": "IAT",
    "ExternalSymbol": "extern",
    "FunctionSymbol": "thunk",
    "ImportedFunctionSymbol": "imported function",
    "ImportedDataSymbol": "imported data",
})
_KIND_ORDER = MappingProxyType({kind: index for index, kind in enumerate(KIND_LABELS)})
FIX_HINT = ("To resolve these, add a map, import library or .def file (*Extra ordinal maps*), a directory with "
            "the DLL (*DLL search paths*), or run *Resolve Ordinal Imports Using DLL...*.")
FIX_HINT_TEXT = FIX_HINT.replace("*", "'")


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def comment_for(action: RenameAction) -> str:
    """IAT comment: ``[ordinal-resolver] Ordinal_WS2_32_23 = ws2_32!#23 -> socket (<source>)``."""
    text = f"{COMMENT_PREFIX} {action.old_name} = {action.module}!#{action.ordinal} -> {action.target or action.new_name}"
    if action.origin:
        text += f" ({action.origin})"
    if action.note:
        text += f"; {action.note}"
    return _shorten(text, MAX_COMMENT_LENGTH)


def tag_text(item: Unresolved) -> str:
    """Data of the tag left on an unresolved import."""
    return _shorten(f"{item.module or '?'}!#{item.ordinal}: {item.explanation}", MAX_COMMENT_LENGTH)


def _cell(text: object) -> str:
    # "&" goes before "<" and ">" so their entities are not escaped twice; escaped brackets stop names
    # from the analysed files from becoming links or remote images.
    value = str(text)
    for char, escaped in (("\\", "\\\\"), ("&", "&amp;"), ("|", "\\|"), ("`", "\\`"), ("*", "\\*"), ("_", "\\_"),
                          ("[", "\\["), ("]", "\\]"), ("<", "&lt;"), (">", "&gt;"), ("\n", " "), ("\r", " ")):
        value = value.replace(char, escaped)
    return value


def _address(value: int) -> str:
    return f"{value:#x}" if value else "-"


def _kinds(kinds: Iterable[str]) -> Tuple[str, ...]:
    ordered = sorted(set(kinds), key=lambda k: (_KIND_ORDER.get(k, len(_KIND_ORDER)), k))
    return tuple(KIND_LABELS.get(kind, kind or "-") for kind in ordered)


def _main_address(items: Sequence[Tuple[str, int]]) -> int:
    for kind, address in items:
        if kind == "ImportAddressSymbol" and address:
            return address
    addresses = [address for _kind, address in items if address]
    return min(addresses) if addresses else 0


@dataclass(frozen=True)
class ImportRow:
    """One import (all of its symbols) in the renamed table."""

    module: str
    ordinal: int
    old: str
    new: str
    address: int
    kinds: Tuple[str, ...]
    origin: str
    note: str
    status: str  #: "" when nothing was applied (preview)
    symbols: int


@dataclass(frozen=True)
class UnresolvedRow:
    module: str
    ordinal: int
    name: str
    address: int
    kinds: Tuple[str, ...]
    reason: str
    explanation: str
    symbols: int


def _preferred(actions: Sequence[RenameAction]) -> RenameAction:
    for kind in ("ImportAddressSymbol", "ExternalSymbol"):
        for action in actions:
            if action.kind == kind:
                return action
    return min(actions, key=lambda a: (len(a.new_name), a.new_name))


def _status(actions: Sequence[RenameAction], applied: Optional[ApplyResult]) -> str:
    if applied is None:
        return ""
    statuses = [applied.status.get(action_key(action)) for action in actions]
    for prefix in ("failed", "skipped"):
        for status in statuses:
            if status and status.startswith(prefix):
                return status
    done = sum(status == STATUS_RENAMED for status in statuses)
    if done == len(statuses):
        return STATUS_RENAMED
    reason = "cancelled" if applied.cancelled else "not reached"
    if done:
        return f"partly renamed ({reason})"
    return f"not renamed ({reason})"


def group_actions(actions: Iterable[RenameAction], applied: Optional[ApplyResult] = None) -> List[ImportRow]:
    """One row per (module, ordinal, target), sorted."""
    groups: Dict[Tuple[str, int, str], List[RenameAction]] = {}
    for action in actions:
        groups.setdefault((action.module, action.ordinal, action.target or action.new_name), []).append(action)
    rows = []
    for (module, ordinal, _target), members in sorted(groups.items()):
        main = _preferred(members)
        rows.append(ImportRow(module, ordinal, main.old_name, main.new_name,
                              _main_address([(a.kind, a.address) for a in members]), _kinds(a.kind for a in members),
                              main.origin, main.note, _status(members, applied), len(members)))
    return rows


def group_unresolved(items: Iterable[Unresolved]) -> List[UnresolvedRow]:
    """One row per (module, ordinal, explanation), sorted."""
    groups: Dict[Tuple[str, int, str], List[Unresolved]] = {}
    for item in items:
        groups.setdefault((item.module, item.ordinal, item.explanation), []).append(item)
    rows = []
    for (module, ordinal, explanation), members in sorted(groups.items()):
        name = min((m.name for m in members), key=lambda n: (len(n), n))
        rows.append(UnresolvedRow(module, ordinal, name, _main_address([(m.kind, m.address) for m in members]),
                                  _kinds(m.kind for m in members), members[0].reason, explanation, len(members)))
    return rows


def _import_count(rows: Iterable[object]) -> int:
    return len({(getattr(row, "module"), getattr(row, "ordinal")) for row in rows})


def count_imports(actions: Iterable[RenameAction]) -> int:
    """How many imports (distinct module and ordinal) ``actions`` rename; each import has 2-3 symbols."""
    return _import_count(actions)


def _summary(plan: RenamePlan, resolved: Sequence[ImportRow], unresolved: Sequence[UnresolvedRow],
             applied: Optional[ApplyResult], dry_run: bool, already_renamed: int) -> str:
    done = _import_count(resolved)
    left = _import_count(unresolved)
    total = done + left
    if total == 0:
        text = "No unresolved ordinal imports found."
    elif dry_run:
        text = f"{done} of {total} ordinal import(s) can be resolved ({len(plan.actions)} symbol(s))"
        if left:
            text += f"; {left} cannot"
        text += ". Nothing was changed: run Resolve Ordinal Imports to apply."
    elif applied is not None:
        renamed = _import_count([row for row in resolved if row.status == STATUS_RENAMED])
        text = (f"Resolved {renamed} of {total} ordinal import(s): renamed {applied.renamed} of {len(plan.actions)} "
                f"symbol(s)")
        if left:
            text += f"; {left} import(s) left unresolved"
        if applied.cancelled:
            text += f" (cancelled after {applied.attempted} of {len(plan.actions)})"
        text += "."
    else:
        text = f"{done} of {total} ordinal import(s) resolvable ({len(plan.actions)} symbol(s))"
        if left:
            text += f"; {left} not"
        text += "."
    if already_renamed:
        text += (f" {already_renamed} symbol(s) had already been renamed by Ordinal Resolver "
                 f"(use Revert Resolved Names to undo them).")
    if plan.mismatches:
        text += f" {len(plan.mismatches)} existing name(s) disagree with the ordinal maps (see below)."
    return text


def _problems(applied: Optional[ApplyResult], problems: Sequence[str]) -> List[str]:
    items = list(problems)
    if applied is not None:
        items += applied.errors + applied.skipped
    return items


def _applied_lines(applied: ApplyResult, planned: int) -> List[str]:
    lines = [f"{applied.renamed} of {planned} symbol(s) renamed",
             f"{applied.typed} symbol(s) typed",
             f"{applied.commented} IAT slot(s) commented"]
    if applied.relinked:
        lines.append(f"{applied.relinked} external location(s) pointed at the resolved name")
    if applied.tagged:
        lines.append(f"{applied.tagged} unresolved import(s) tagged (Tags pane: 'Unresolved Ordinal Import')")
    if applied.attached_libraries:
        lines.append(f"type library(ies) attached to type the imports: {', '.join(applied.attached_libraries)} "
                     f"(Revert Resolved Names cannot detach them)")
    if applied.errors or applied.skipped:
        lines.append(f"{len(applied.errors)} failed, {len(applied.skipped)} skipped (see Problems)")
    if applied.cancelled:
        lines.append(f"cancelled after {applied.attempted} of {planned} symbol(s); the rest was not renamed")
    return lines


def _resolved_heading(dry_run: bool, applied: Optional[ApplyResult]) -> str:
    if dry_run:
        return "Would be renamed"
    return "Renamed" if applied is not None else "Resolvable"


def plan_markdown(plan: RenamePlan, *, title: str = "Ordinal Resolver", applied: Optional[ApplyResult] = None,
                  sources: Sequence[str] = (), problems: Sequence[str] = (), conflicts: Sequence[Conflict] = (),
                  dry_run: bool = False, already_renamed: int = 0, renaming_mismatches: bool = False,
                  notes: Sequence[str] = ()) -> str:
    """Deterministic Markdown report of ``plan`` (and of ``applied``, when given)."""
    resolved = group_actions(plan.actions, applied)
    unresolved = group_unresolved(plan.unresolved)
    lines = [f"# {_cell(title)}", "", _cell(_summary(plan, resolved, unresolved, applied, dry_run, already_renamed)),
             ""]
    if applied is not None:
        lines += ["## Applied", ""] + [f"* {_cell(line)}" for line in _applied_lines(applied, len(plan.actions))]
        lines.append("")
    issues = _problems(applied, problems)
    if issues:
        lines += ["## Problems", ""] + _bullets(issues) + [""]
    if resolved:
        with_status = applied is not None
        with_note = any(row.note for row in resolved)
        header = "| Module | Ordinal | Placeholder | New name | IAT address | Symbols | Source |"
        rule = "| --- | ---: | --- | --- | --- | --- | --- |"
        if with_note:
            header, rule = header + " Note |", rule + " --- |"
        if with_status:
            header, rule = header + " Status |", rule + " --- |"
        lines += [f"## {_resolved_heading(dry_run, applied)}", "", header, rule]
        for row in resolved[:MAX_REPORT_ROWS]:
            cells = [_cell(row.module), str(row.ordinal), _cell(row.old), _cell(row.new), _address(row.address),
                     _cell(", ".join(row.kinds)), _cell(row.origin or "-")]
            if with_note:
                cells.append(_cell(row.note or "-"))
            if with_status:
                cells.append(_cell(row.status))
            lines.append("| " + " | ".join(cells) + " |")
        lines += _more_rows(len(resolved))
        lines.append("")
    if unresolved:
        lines += ["## Unresolved", "", "| Module | Ordinal | Placeholder | IAT address | Symbols | Why |",
                  "| --- | ---: | --- | --- | --- | --- |"]
        for item in unresolved[:MAX_REPORT_ROWS]:
            lines.append(f"| {_cell(item.module or '?')} | {item.ordinal} | {_cell(item.name)} | "
                         f"{_address(item.address)} | {_cell(', '.join(item.kinds))} | {_cell(item.explanation)} |")
        lines += _more_rows(len(unresolved))
        lines.append("")
        if any(item.reason in FIXABLE_REASONS for item in unresolved):
            lines += [FIX_HINT, ""]
    if plan.mismatches:
        lines += ["## Names that disagree with the ordinal maps", "",
                  "These imports by ordinal already had a name, but the configured ordinal maps (*Extra ordinal "
                  "maps*) name the ordinal differently. The existing name probably came from a type library for "
                  "another build of the DLL.", "",
                  "| Address | Module | Ordinal | Current name | Name in the maps | Source |",
                  "| --- | --- | ---: | --- | --- | --- |"]
        for item in _sorted_mismatches(plan.mismatches)[:MAX_REPORT_ROWS]:
            lines.append(f"| {_address(item.address)} | {_cell(item.module)} | {item.ordinal} | {_cell(item.name)} | "
                         f"{_cell(item.expected)} | {_cell(item.origin or '-')} |")
        lines += _more_rows(len(plan.mismatches))
        lines.append("")
        if renaming_mismatches:
            lines += ["They are renamed too, because *Rename mismatched names* is on.", ""]
        else:
            lines += ["Turn on *Rename mismatched names* (`ordinal_resolver.renameMismatched`) to replace them.", ""]
    if conflicts:
        lines += ["## Sources disagree", "", "| Module | Ordinal | Used | From | Ignored | From |",
                  "| --- | ---: | --- | --- | --- | --- |"]
        for item in _sorted_conflicts(conflicts)[:MAX_CONFLICT_ROWS]:
            lines.append(f"| {_cell(item.module)} | {item.ordinal} | {_cell(item.kept)} | {_cell(item.kept_origin or '-')}"
                         f" | {_cell(item.other)} | {_cell(item.other_origin or '-')} |")
        if len(conflicts) > MAX_CONFLICT_ROWS:
            lines.append("")
            lines.append(f"... and {len(conflicts) - MAX_CONFLICT_ROWS} more.")
        lines.append("")
    if sources or notes:
        lines += ["## Sources", ""]
    if sources:
        lines += ["In order of precedence (an earlier source wins):", ""]
        lines += [f"{index}. {_cell(source)}" for index, source in enumerate(sources, 1)] + [""]
    if notes:
        lines += ["Also:", ""] + [f"* {_cell(note)}" for note in notes] + [""]
    return "\n".join(lines)


def _more_rows(total: int) -> List[str]:
    """The line that ends a Markdown table cut at MAX_REPORT_ROWS rows (nothing when it was not cut)."""
    if total <= MAX_REPORT_ROWS:
        return []
    return ["", f"... and {total - MAX_REPORT_ROWS} more (the plain-text report lists them all)."]


def _bullets(items: Iterable[object]) -> List[str]:
    """A Markdown list of at most MAX_REPORT_ROWS items, like the tables."""
    items = list(items)
    lines = [f"* {_cell(item)}" for item in items[:MAX_REPORT_ROWS]]
    return lines + _more_rows(len(items))


def _sorted_mismatches(items: Iterable[Mismatch]) -> List[Mismatch]:
    return sorted(items, key=lambda m: (m.module, m.ordinal, m.address, m.kind, m.name))


def _sorted_conflicts(items: Iterable[Conflict]) -> List[Conflict]:
    return sorted(items, key=lambda c: (c.module, c.ordinal, c.kept, c.other, c.other_origin))


def plan_text(plan: RenamePlan, *, title: str = "Ordinal Resolver", applied: Optional[ApplyResult] = None,
              sources: Sequence[str] = (), problems: Sequence[str] = (), conflicts: Sequence[Conflict] = (),
              dry_run: bool = False, already_renamed: int = 0, renaming_mismatches: bool = False,
              notes: Sequence[str] = ()) -> str:
    """Deterministic plain-text report of ``plan`` (same content as :func:`plan_markdown`)."""
    resolved = group_actions(plan.actions, applied)
    unresolved = group_unresolved(plan.unresolved)
    lines = [title, "=" * len(title), _summary(plan, resolved, unresolved, applied, dry_run, already_renamed)]
    if applied is not None:
        lines += [f"applied: {line}" for line in _applied_lines(applied, len(plan.actions))]
    lines += [f"problem: {issue}" for issue in _problems(applied, problems)]
    if resolved:
        lines.append(f"{_resolved_heading(dry_run, applied)}:")
    for row in resolved:
        line = (f"  {_address(row.address):>12}  {row.module}!#{row.ordinal}  {row.old} -> {row.new}"
                f"  [{', '.join(row.kinds)}; {row.origin or '-'}]")
        if row.note:
            line += f"  ({row.note})"
        if row.status:
            line += f"  {row.status}"
        lines.append(line)
    if unresolved:
        lines.append("Unresolved:")
    for item in unresolved:
        lines.append(f"  {_address(item.address):>12}  {item.module or '?'}!#{item.ordinal}  {item.name}: "
                     f"{item.explanation}")
    if any(item.reason in FIXABLE_REASONS for item in unresolved):
        lines.append(FIX_HINT_TEXT)
    if plan.mismatches:
        lines.append("Names that disagree with the ordinal maps:")
    for mismatch in _sorted_mismatches(plan.mismatches):
        lines.append(f"  {_address(mismatch.address):>12}  {mismatch.module}!#{mismatch.ordinal}  {mismatch.name}, "
                     f"maps: {mismatch.expected} ({mismatch.origin or '-'})")
    if conflicts:
        lines.append("Sources disagree:")
    for conflict in _sorted_conflicts(conflicts)[:MAX_CONFLICT_ROWS]:
        lines.append(f"  {conflict.module}!#{conflict.ordinal}: used {conflict.kept} ({conflict.kept_origin or '-'}), "
                     f"ignored {conflict.other} ({conflict.other_origin or '-'})")
    if len(conflicts) > MAX_CONFLICT_ROWS:
        lines.append(f"  ... and {len(conflicts) - MAX_CONFLICT_ROWS} more")
    for source in sources:
        lines.append(f"source: {source}")
    for note in notes:
        lines.append(f"note: {note}")
    return "\n".join(lines) + "\n"


def _revert_summary(result: RevertResult) -> str:
    if result.cancelled:
        return (f"Cancelled after {result.attempted} of {result.total} recorded rename(s): restored "
                f"{result.restored} placeholder name(s). The rest and the tags are still recorded; run Revert "
                f"Resolved Names again to finish.")
    if not result.records and not result.errors:
        return "Nothing to revert: Ordinal Resolver has not renamed anything in this view."
    return f"Restored {result.restored} placeholder name(s)."


def _revert_lines(result: RevertResult) -> List[str]:
    lines = [f"{result.restored} placeholder name(s) restored"]
    if result.types_restored or result.types_kept:
        lines.append(f"{result.types_restored} data-variable type(s) put back as they were before the rename")
    if result.types_kept:
        lines.append(f"{result.types_kept} data-variable type(s) left alone because you changed them after the rename")
    if result.comments_removed:
        lines.append(f"{result.comments_removed} comment(s) removed")
    if result.tags_removed:
        lines.append(f"{result.tags_removed} tag(s) removed")
    if result.links_restored:
        lines.append(f"{result.links_restored} external location(s) restored")
    if result.changed:
        lines.append(f"{result.changed} symbol(s) left alone because they were renamed again after Ordinal Resolver "
                     f"renamed them")
    if result.missing:
        lines.append(f"{result.missing} renamed symbol(s) no longer present (undone, or removed)")
    return lines


def _libraries_line(result: RevertResult) -> List[str]:
    if not result.libraries_kept:
        return []
    return [f"type library(ies) attached by Ordinal Resolver stay attached, because Binary Ninja cannot detach a "
            f"type library: {', '.join(result.libraries_kept)}"]


def revert_markdown(result: RevertResult, *, title: str = "Ordinal Resolver: revert") -> str:
    lines = [f"# {_cell(title)}", "", _cell(_revert_summary(result)), ""]
    items = (_revert_lines(result) if result.records or result.errors else []) + _libraries_line(result)
    if items:
        lines += [f"* {_cell(line)}" for line in items] + [""]
    for heading, items in (("Left alone (changed after the rename)", result.changed_items),
                           ("No longer present", result.missing_items), ("Problems", result.errors)):
        if items:
            lines += [f"## {heading}", ""] + _bullets(items) + [""]
    return "\n".join(lines)


def revert_text(result: RevertResult, *, title: str = "Ordinal Resolver: revert") -> str:
    lines = [title, "=" * len(title), _revert_summary(result)]
    if result.records or result.errors:
        lines += [f"  {line}" for line in _revert_lines(result)]
    lines += [f"  {line}" for line in _libraries_line(result)]
    lines += [f"left alone: {item}" for item in result.changed_items]
    lines += [f"no longer present: {item}" for item in result.missing_items]
    lines += [f"problem: {item}" for item in result.errors]
    return "\n".join(lines) + "\n"
