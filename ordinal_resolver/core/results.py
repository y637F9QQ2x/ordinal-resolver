"""What applying or reverting a plan did (filled in by the Binary Ninja adapter, read by the reports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

__all__ = ["ActionKey", "ApplyResult", "RevertResult", "STATUS_RENAMED", "action_key"]

#: ``(address, kind, old name)`` of a rename action.
ActionKey = Tuple[int, str, str]
STATUS_RENAMED = "renamed"


def action_key(action: object) -> ActionKey:
    """Key of a :class:`~ordinal_resolver.core.planner.RenameAction` in :attr:`ApplyResult.status`."""
    return (getattr(action, "address", 0), getattr(action, "kind", ""), getattr(action, "old_name", ""))


@dataclass
class ApplyResult:
    """Outcome of applying a rename plan to a view."""

    renamed: int = 0
    typed: int = 0
    commented: int = 0
    tagged: int = 0  #: unresolved imports tagged in the view
    retagged: bool = False  #: the tags were rewritten (False when the earlier run's tags were already right)
    relinked: int = 0  #: external locations pointed at the resolved name
    skipped: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    cancelled: bool = False
    attempted: int = 0  #: actions reached before the run ended (all of them unless cancelled)
    #: Per action: "renamed", "failed: <why>" or "skipped: <why>"; actions never reached are absent.
    status: Dict[ActionKey, str] = field(default_factory=dict)
    #: Platform type libraries attached to the view to type the renamed imports (Revert cannot detach them).
    attached_libraries: List[str] = field(default_factory=list)


@dataclass
class RevertResult:
    """Outcome of reverting the renames recorded in a view."""

    restored: int = 0  #: placeholder names brought back
    changed: int = 0  #: renamed symbols left alone because they were changed after the rename
    missing: int = 0  #: renamed symbols that no longer exist (for example undone)
    types_restored: int = 0
    types_kept: int = 0  #: data-variable types left alone because they were changed after the rename
    comments_removed: int = 0
    tags_removed: int = 0
    links_restored: int = 0
    errors: List[str] = field(default_factory=list)
    changed_items: List[str] = field(default_factory=list)
    missing_items: List[str] = field(default_factory=list)
    #: Type libraries Ordinal Resolver attached that stay attached (Binary Ninja cannot detach a type library).
    libraries_kept: List[str] = field(default_factory=list)
    #: The user cancelled: only ``attempted`` of the ``total`` recorded renames were handled; the rest (and the
    #: tags) stay recorded, so the next revert finishes the job.
    cancelled: bool = False
    attempted: int = 0
    total: int = 0

    @property
    def records(self) -> int:
        return self.restored + self.changed + self.missing
