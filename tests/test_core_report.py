import re

from ordinal_resolver.core import report
from ordinal_resolver.core.ordinal_map import Conflict, OrdinalMap
from ordinal_resolver.core.planner import ImportSymbol, Mismatch, RenameAction, RenamePlan, Unresolved, build_plan
from ordinal_resolver.core.report import (
    COMMENT_PREFIX,
    MAX_COMMENT_LENGTH,
    MAX_CONFLICT_ROWS,
    MAX_REPORT_ROWS,
    comment_for,
    count_imports,
    group_actions,
    group_unresolved,
    plan_markdown,
    plan_text,
    revert_markdown,
    revert_text,
    tag_text,
)
from ordinal_resolver.core.results import ApplyResult, RevertResult, action_key

MAPS = {("ws2_32", 19): "send", ("ws2_32", 23): "socket", ("mfc42", 1575): "?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z"}


def _plan():
    return build_plan([
        ImportSymbol("Ordinal_WS2_32_23", 0x403010, "WS2_32", 23, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_WS2_32_19", 0x403014, "WS2_32", 19, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_MFC42_1575", 0x403020, "MFC42", 1575, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_WS2_32_77", 0x403018, "WS2_32", 77, "ImportAddressSymbol"),
        ImportSymbol("#5", 0, "", 0, "ExternalSymbol"),
    ], MAPS)


def _applied(plan, failed=()):
    result = ApplyResult(attempted=len(plan.actions))
    for action in plan.actions:
        if action.old_name in failed:
            result.status[action_key(action)] = "failed: locked"
            result.errors.append(f"{action.old_name}: locked")
        else:
            result.status[action_key(action)] = "renamed"
            result.renamed += 1
    return result


def test_comment_for():
    action = RenameAction("Ordinal_WS2_32_23", "socket", "ws2_32", 23, 0x403010, target="socket")
    assert comment_for(action) == "[ordinal-resolver] Ordinal_WS2_32_23 = ws2_32!#23 -> socket"
    assert comment_for(action).startswith(COMMENT_PREFIX)
    sourced = RenameAction("Ordinal_WS2_32_23", "socket", "ws2_32", 23, target="socket", origin="maps.json",
                           note="also X")
    assert comment_for(sourced) == "[ordinal-resolver] Ordinal_WS2_32_23 = ws2_32!#23 -> socket (maps.json); also X"
    untargeted = RenameAction("Ordinal_M_1", "x", "m", 1)
    assert comment_for(untargeted).endswith("m!#1 -> x")


def test_comment_is_capped():
    action = RenameAction("Ordinal_M_1", "x", "m", 1, target="x", note="y" * 5000)
    text = comment_for(action)
    assert len(text) == MAX_COMMENT_LENGTH and text.endswith("...")


def test_tag_text():
    item = Unresolved("Ordinal_M_9", "m", 9, 0x10, "r", "the maps know 1 ordinal(s) of m, but not #9")
    assert tag_text(item) == "m!#9: the maps know 1 ordinal(s) of m, but not #9"
    assert tag_text(Unresolved("#9", "", 9, 0, "module unknown")) == "?!#9: module unknown"


def test_markdown_report_known_answer():
    plan = _plan()
    text = plan_markdown(plan, applied=_applied(plan), sources=["maps.json: 3 relevant entries (3 new)"])
    assert text == "\n".join([
        "# Ordinal Resolver",
        "",
        "Resolved 3 of 5 ordinal import(s): renamed 3 of 3 symbol(s); 2 import(s) left unresolved.",
        "",
        "## Applied",
        "",
        "* 3 of 3 symbol(s) renamed",
        "* 0 symbol(s) typed",
        "* 0 IAT slot(s) commented",
        "",
        "## Renamed",
        "",
        "| Module | Ordinal | Placeholder | New name | IAT address | Symbols | Source | Status |",
        "| --- | ---: | --- | --- | --- | --- | --- | --- |",
        "| mfc42 | 1575 | Ordinal\\_MFC42\\_1575 | ?AfxWinInit@@YGHPAUHINSTANCE\\_\\_@@0PADH@Z | 0x403020 | IAT | - | "
        "renamed |",
        "| ws2\\_32 | 19 | Ordinal\\_WS2\\_32\\_19 | send | 0x403014 | IAT | - | renamed |",
        "| ws2\\_32 | 23 | Ordinal\\_WS2\\_32\\_23 | socket | 0x403010 | IAT | - | renamed |",
        "",
        "## Unresolved",
        "",
        "| Module | Ordinal | Placeholder | IAT address | Symbols | Why |",
        "| --- | ---: | --- | --- | --- | --- |",
        "| ? | 5 | #5 | - | extern | neither the name nor the symbol's namespace names the DLL |",
        "| ws2\\_32 | 77 | Ordinal\\_WS2\\_32\\_77 | 0x403018 | IAT | the maps know 2 ordinal(s) of ws2\\_32, but not #77 |",
        "",
        "To resolve these, add a map, import library or .def file (*Extra ordinal maps*), a directory with the DLL "
        "(*DLL search paths*), or run *Resolve Ordinal Imports Using DLL...*.",
        "",
        "## Sources",
        "",
        "In order of precedence (an earlier source wins):",
        "",
        "1. maps.json: 3 relevant entries (3 new)",
        "",
    ])


def test_preview_report_says_nothing_changed():
    text = plan_markdown(_plan(), title="Ordinal Resolver: preview", dry_run=True)
    assert "3 of 5 ordinal import(s) can be resolved (3 symbol(s)); 2 cannot. Nothing was changed: run Resolve " \
           "Ordinal Imports to apply." in text
    assert "## Would be renamed" in text and "## Renamed" not in text and "Status" not in text
    assert "## Applied" not in text


def test_plan_without_apply_information():
    text = plan_markdown(_plan())
    assert "3 of 5 ordinal import(s) resolvable (3 symbol(s)); 2 not." in text and "## Resolvable" in text
    assert "3 of 3 ordinal import(s) resolvable (3 symbol(s))." in plan_markdown(build_plan(
        ["Ordinal_WS2_32_23", "Ordinal_WS2_32_19", "Ordinal_MFC42_1575"], MAPS))


def test_symbols_of_one_import_share_a_row():
    plan = build_plan([
        ImportSymbol("Ordinal_WS2_32_23", 0x405000, "", 23, "ExternalSymbol"),
        ImportSymbol("Ordinal_WS2_32_23", 0x403000, "WS2_32", 23, "ImportAddressSymbol"),
        ImportSymbol("j_Ordinal_WS2_32_23", 0x401000, "WS2_32", 0, "FunctionSymbol"),
        ImportSymbol("Ordinal_WS2_32_77", 0x405004, "", 77, "ExternalSymbol"),
        ImportSymbol("Ordinal_WS2_32_77", 0x403004, "WS2_32", 77, "ImportAddressSymbol"),
    ], MAPS)
    (row,) = group_actions(plan.actions)
    assert (row.old, row.new, row.address, row.kinds, row.symbols) == (
        "Ordinal_WS2_32_23", "socket", 0x403000, ("IAT", "extern", "thunk"), 3)
    (left,) = group_unresolved(plan.unresolved)
    assert (left.address, left.kinds, left.symbols) == (0x403004, ("IAT", "extern"), 2)
    text = plan_markdown(plan, dry_run=True)
    assert "1 of 2 ordinal import(s) can be resolved (3 symbol(s)); 1 cannot." in text
    assert text.count("| ws2\\_32 | 23 |") == 1


def test_rows_without_an_iat_address_use_the_lowest_address():
    plan = build_plan([ImportSymbol("Ordinal_WS2_32_23", 0x405000, "", 23, "ExternalSymbol"),
                       ImportSymbol("j_Ordinal_WS2_32_23", 0x401000, "WS2_32", 0, "FunctionSymbol"),
                       ImportSymbol("#9", 0, "", 0, "")], MAPS)
    (row,) = group_actions(plan.actions)
    assert row.address == 0x401000 and row.new == "socket" and row.kinds == ("extern", "thunk")
    only_thunk = group_actions([RenameAction("j_Ordinal_M_1", "j_x", "m", 1, 0x10, "FunctionSymbol", "x")])
    assert only_thunk[0].new == "j_x" and only_thunk[0].kinds == ("thunk",)
    (left,) = group_unresolved(plan.unresolved)
    assert left.address == 0 and left.kinds == ("-",)


def test_statuses_of_failed_cancelled_and_partial_rows():
    plan = build_plan([
        ImportSymbol("Ordinal_WS2_32_23", 0x403000, "WS2_32", 23, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_WS2_32_23", 0x405000, "", 23, "ExternalSymbol"),
        ImportSymbol("Ordinal_WS2_32_19", 0x403004, "WS2_32", 19, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_MFC42_1575", 0x403008, "MFC42", 1575, "ImportAddressSymbol"),
    ], MAPS)
    applied = ApplyResult(renamed=1, attempted=2, cancelled=True)
    applied.status[action_key(plan.actions[0])] = "renamed"
    applied.status[action_key(plan.actions[2])] = "skipped: symbol no longer present"
    applied.skipped.append("Ordinal_WS2_32_19 at 0x403004: symbol no longer present")
    rows = {row.ordinal: row.status for row in group_actions(plan.actions, applied)}
    assert rows == {23: "partly renamed (cancelled)", 19: "skipped: symbol no longer present",
                    1575: "not renamed (cancelled)"}
    text = plan_markdown(plan, applied=applied)
    assert "Resolved 0 of 3 ordinal import(s): renamed 1 of 4 symbol(s) (cancelled after 2 of 4)." in text
    assert "* cancelled after 2 of 4 symbol(s); the rest was not renamed" in text
    assert "* 0 failed, 1 skipped (see Problems)" in text
    assert "## Problems" in text and "symbol no longer present" in text
    not_reached = ApplyResult()
    assert {r.status for r in group_actions(plan.actions[:1], not_reached)} == {"not renamed (not reached)"}


def test_failed_rows_show_the_error():
    plan = _plan()
    applied = _applied(plan, failed=("Ordinal_WS2_32_19",))
    text = plan_markdown(plan, applied=applied)
    assert "| ws2\\_32 | 19 | Ordinal\\_WS2\\_32\\_19 | send | 0x403014 | IAT | - | failed: locked |" in text
    assert "Resolved 2 of 5 ordinal import(s): renamed 2 of 3 symbol(s)" in text
    assert "* Ordinal\\_WS2\\_32\\_19: locked" in text
    assert "failed: locked" in plan_text(plan, applied=applied)


def test_applied_section_lists_types_comments_links_and_tags():
    plan = _plan()
    applied = _applied(plan)
    applied.typed, applied.commented, applied.relinked, applied.tagged = 2, 3, 1, 2
    text = plan_markdown(plan, applied=applied)
    for line in ("* 2 symbol(s) typed", "* 3 IAT slot(s) commented",
                 "* 1 external location(s) pointed at the resolved name",
                 "* 2 unresolved import(s) tagged (Tags pane: 'Unresolved Ordinal Import')"):
        assert line in text
    assert "applied: 2 unresolved import(s) tagged" in plan_text(plan, applied=applied)


def test_source_problems_are_listed():
    text = plan_markdown(_plan(), problems=["C:/dlls/ws2_32.dll is x64 but the view is x86; skipped"])
    assert "## Problems\n\n* C:/dlls/ws2\\_32.dll is x64 but the view is x86; skipped" in text
    assert "problem: C:/dlls/ws2_32.dll is x64" in plan_text(_plan(), problems=["C:/dlls/ws2_32.dll is x64"])


def test_sources_and_notes_appear_in_the_rows():
    maps = OrdinalMap()
    maps.add("ws2_32", 23, "socket", origin="C:/maps/a.json")
    maps.add_candidates("mfc42", 7, ["A", "B"], origin="maps.json")
    plan = build_plan(["Ordinal_WS2_32_23", "Ordinal_MFC42_7"], maps, folded="first")
    text = plan_markdown(plan, dry_run=True)
    assert "| Source | Note |" in text
    assert "| C:/maps/a.json | - |" in text
    assert "| maps.json | identical code folding; the same code is also B |" in text
    plain = plan_text(plan, dry_run=True)
    assert "Ordinal_MFC42_7 -> A  [-; maps.json]  (identical code folding; the same code is also B)" in plain


def test_unresolved_hint_only_for_fixable_reasons():
    plan = build_plan([ImportSymbol("#5", 0, "", 0)], MAPS)
    assert "To resolve these" not in plan_markdown(plan) and "To resolve these" not in plan_text(plan)
    maps = OrdinalMap()
    maps.add_candidates("m", 1, ["A", "B"])
    folded = build_plan(["Ordinal_M_1"], maps)
    assert "the code is shared by A, B" in plan_markdown(folded) and "To resolve these" not in plan_markdown(folded)
    missing = build_plan(["Ordinal_ZZ_1"], MAPS)
    assert "no map, DLL or import library consulted has entries for zz" in plan_markdown(missing)
    assert "To resolve these" in plan_markdown(missing)


def test_markdown_escapes_table_syntax():
    plan = build_plan([ImportSymbol("Ordinal_M_1", 0x10)], {("m", 1): "a|b`c*d<e>f\\g"})
    row = [line for line in plan_markdown(plan, title="T|x").splitlines() if line.startswith("| m |")][0]
    assert "a\\|b\\`c\\*d&lt;e&gt;f\\\\g" in row
    assert plan_markdown(plan, title="T|x").startswith("# T\\|x")


def test_markdown_escapes_links_images_and_entities():
    assert report._cell("[x](http://e/)") == "\\[x\\](http://e/)"
    assert report._cell("a&lt;b") == "a&amp;lt;b"
    assert report._cell("<&>") == "&lt;&amp;&gt;"  # "&" is escaped before the entities are added
    plan = RenamePlan((), (Unresolved("![i](http://e/p.png)", "m", 5, 0x10, "ordinal missing from the map"),), 0)
    row = [line for line in plan_markdown(plan).splitlines() if line.startswith("| m | 5 |")][0]
    assert "!\\[i\\](http://e/p.png)" in row
    assert re.search(r"(?<!\\)[\[\]]", row) is None


def test_markdown_lists_are_capped_but_the_text_reports_are_not():
    # Undoing a large resolve and then reverting listed one bullet per record, freezing the report view.
    count = MAX_REPORT_ROWS + 7
    result = RevertResult(changed=count, missing=count, changed_items=[f"chg{i}" for i in range(count)],
                          missing_items=[f"gone{i}" for i in range(count)], errors=[f"err{i}" for i in range(count)])
    lines = revert_markdown(result).splitlines()
    for prefix in ("* chg", "* gone", "* err"):
        assert sum(line.startswith(prefix) for line in lines) == MAX_REPORT_ROWS
    assert lines.count("... and 7 more (the plain-text report lists them all).") == 3
    plain = revert_text(result)
    assert all(plain.count(f"{word}{count - 1}\n") == 1 for word in ("chg", "gone", "err"))
    applied = ApplyResult(errors=[f"bad{i}" for i in range(count)])
    lines = plan_markdown(RenamePlan((), (), 0, ()), applied=applied, problems=["first"]).splitlines()
    assert sum(line.startswith("* bad") for line in lines) == MAX_REPORT_ROWS - 1
    assert "... and 8 more (the plain-text report lists them all)." in lines
    assert f"bad{count - 1}" in plan_text(RenamePlan((), (), 0, ()), applied=applied)


def test_markdown_tables_are_capped_but_the_text_report_is_not():
    count = MAX_REPORT_ROWS + 5
    actions = tuple(RenameAction(f"Ordinal_M_{i}", f"f{i}", "m", i, 0x10000 + 4 * i, "ImportAddressSymbol", f"f{i}")
                    for i in range(1, count + 1))
    unresolved = tuple(Unresolved(f"Ordinal_N_{i}", "n", i, 0x20000 + 4 * i, "ordinal missing from the map")
                       for i in range(1, count + 1))
    mismatches = tuple(Mismatch(f"g{i}", "mm", i, 0x30000 + 4 * i, "ImportAddressSymbol", f"h{i}", "maps.json")
                       for i in range(1, count + 1))
    plan = RenamePlan(actions, unresolved, 0, mismatches)
    lines = plan_markdown(plan).splitlines()
    assert sum(line.startswith("| m | ") for line in lines) == MAX_REPORT_ROWS
    assert sum(line.startswith("| n | ") for line in lines) == MAX_REPORT_ROWS
    assert sum(line.startswith("| 0x") for line in lines) == MAX_REPORT_ROWS
    assert lines.count("... and 5 more (the plain-text report lists them all).") == 3
    plain = plan_text(plan).splitlines()
    assert sum(" m!#" in line for line in plain) == count
    assert sum(" n!#" in line for line in plain) == count
    assert sum(" mm!#" in line for line in plain) == count
    small = plan_markdown(RenamePlan(actions[:3], unresolved[:3], 0, mismatches[:3]))
    assert "more (the plain-text report lists them all)" not in small


def test_empty_plan():
    plan = build_plan(["CreateFileW"], MAPS)
    assert "No unresolved ordinal imports found." in plan_markdown(plan)
    assert plan_text(plan) == "Ordinal Resolver\n================\nNo unresolved ordinal imports found.\n"


def test_rerun_says_what_was_already_renamed():
    plan = build_plan(["socket"], MAPS)
    text = plan_markdown(plan, already_renamed=4)
    assert ("No unresolved ordinal imports found. 4 symbol(s) had already been renamed by Ordinal Resolver "
            "(use Revert Resolved Names to undo them).") in text


def test_mismatches_section():
    mismatch = Mismatch("WSAStartupX", "ws2_32", 115, 0x403000, "ImportAddressSymbol", "WSAStartup", "ws2_32.lib")
    plan = RenamePlan((), (), 1, (mismatch,))
    text = plan_markdown(plan)
    assert "1 existing name(s) disagree with the ordinal maps (see below)." in text
    assert "## Names that disagree with the ordinal maps" in text and "*Extra ordinal maps*" in text
    assert "| 0x403000 | ws2\\_32 | 115 | WSAStartupX | WSAStartup | ws2\\_32.lib |" in text
    assert "Turn on *Rename mismatched names* (`ordinal_resolver.renameMismatched`)" in text
    assert "They are renamed too" in plan_markdown(plan, renaming_mismatches=True)
    assert "0x403000  ws2_32!#115  WSAStartupX, maps: WSAStartup (ws2_32.lib)" in plan_text(plan)
    unknown = RenamePlan((), (), 1, (Mismatch("x", "m", 1, 0, "ImportAddressSymbol", "y"),))
    assert "| - | m | 1 | x | y | - |" in plan_markdown(unknown) and "x, maps: y (-)" in plan_text(unknown)


def test_conflicts_section_is_capped():
    conflicts = [Conflict("ws2_32", n, "a", "C:/x.dll", "b", "vendor.lib") for n in range(MAX_CONFLICT_ROWS + 3)]
    text = plan_markdown(_plan(), conflicts=conflicts)
    assert "## Sources disagree" in text and "| ws2\\_32 | 0 | a | C:/x.dll | b | vendor.lib |" in text
    assert "... and 3 more." in text
    plain = plan_text(_plan(), conflicts=conflicts[:1] + [Conflict("m", 1, "a", "", "b", "")])
    assert "ws2_32!#0: used a (C:/x.dll), ignored b (vendor.lib)" in plain
    assert "m!#1: used a (-), ignored b (-)" in plain
    assert "... and 3 more" in plan_text(_plan(), conflicts=conflicts)


def test_text_report_known_answer():
    text = plan_text(_plan(), title="Preview", sources=["map.json"], dry_run=True)
    assert text.splitlines() == [
        "Preview",
        "=======",
        "3 of 5 ordinal import(s) can be resolved (3 symbol(s)); 2 cannot. Nothing was changed: run Resolve Ordinal "
        "Imports to apply.",
        "Would be renamed:",
        "      0x403020  mfc42!#1575  Ordinal_MFC42_1575 -> ?AfxWinInit@@YGHPAUHINSTANCE__@@0PADH@Z  [IAT; -]",
        "      0x403014  ws2_32!#19  Ordinal_WS2_32_19 -> send  [IAT; -]",
        "      0x403010  ws2_32!#23  Ordinal_WS2_32_23 -> socket  [IAT; -]",
        "Unresolved:",
        "             -  ?!#5  #5: neither the name nor the symbol's namespace names the DLL",
        "      0x403018  ws2_32!#77  Ordinal_WS2_32_77: the maps know 2 ordinal(s) of ws2_32, but not #77",
        "To resolve these, add a map, import library or .def file ('Extra ordinal maps'), a directory with the DLL "
        "('DLL search paths'), or run 'Resolve Ordinal Imports Using DLL...'.",
        "source: map.json",
    ]


def test_reports_are_deterministic():
    assert plan_markdown(_plan()) == plan_markdown(_plan()) and plan_text(_plan()) == plan_text(_plan())


def test_revert_reports():
    empty = RevertResult()
    assert "Nothing to revert: Ordinal Resolver has not renamed anything in this view." in revert_markdown(empty)
    assert revert_text(empty).splitlines()[-1].startswith("Nothing to revert")
    result = RevertResult(restored=4, changed=1, missing=1, types_restored=2, types_kept=1, comments_removed=2,
                          tags_removed=3, links_restored=1, errors=["x at 0x1: locked"],
                          changed_items=["socket at 0x403000 (ImportAddressSymbol) is now called my_socket"],
                          missing_items=["send at 0x403004 (ImportAddressSymbol)"])
    text = revert_markdown(result)
    for line in ("Restored 4 placeholder name(s).", "* 2 data-variable type(s) put back as they were before the rename",
                 "* 1 data-variable type(s) left alone because you changed them after the rename",
                 "* 2 comment(s) removed", "* 3 tag(s) removed", "* 1 external location(s) restored",
                 "* 1 symbol(s) left alone because they were renamed again after Ordinal Resolver renamed them",
                 "* 1 renamed symbol(s) no longer present (undone, or removed)",
                 "## Left alone (changed after the rename)", "## No longer present", "## Problems"):
        assert line in text, line
    plain = revert_text(result)
    assert "left alone: socket at 0x403000" in plain and "no longer present: send at 0x403004" in plain
    assert "problem: x at 0x1: locked" in plain
    assert result.records == 6
    minimal = revert_markdown(RevertResult(restored=1))
    assert "type(s)" not in minimal and "## Problems" not in minimal


def test_notes_follow_the_sources():
    source, note = "maps.json: 3 relevant entries (3 new)", "zzz.dll not found (for x86) in: C:/d"
    text = plan_markdown(_plan(), sources=[source], notes=[note])
    assert text.endswith(f"1. {source}\n\nAlso:\n\n* {note}\n")
    only_notes = plan_markdown(_plan(), notes=["module alias a = b: 3 entries"])
    assert "## Sources\n\nAlso:" in only_notes and "In order of precedence" not in only_notes
    assert plan_text(_plan(), notes=["n1"]).endswith("note: n1\n")


def test_a_few_conflicts_are_listed_without_a_tail():
    text = plan_markdown(_plan(), conflicts=[Conflict("ws2_32", 23, "socket", "C:/a.dll", "WSASocketA", "vendor.lib")])
    assert "| ws2\\_32 | 23 | socket | C:/a.dll | WSASocketA | vendor.lib |" in text and "more." not in text


def test_count_imports_counts_module_and_ordinal_pairs():
    plan = build_plan([
        ImportSymbol("Ordinal_WS2_32_23", 0x403000, "WS2_32", 23, "ImportAddressSymbol"),
        ImportSymbol("Ordinal_WS2_32_23", 0x405000, "WS2_32.dll", 23, "ExternalSymbol"),
        ImportSymbol("j_Ordinal_WS2_32_23", 0x401000, "", 23, "FunctionSymbol"),
        ImportSymbol("Ordinal_WS2_32_19", 0x403004, "WS2_32", 19, "ImportAddressSymbol"),
    ], MAPS)
    assert (count_imports(plan.actions), len(plan.actions)) == (2, 4)
    assert count_imports(()) == 0
    # The preview summary counts the same way.
    assert "2 of 2 ordinal import(s) can be resolved (4 symbol(s))" in plan_markdown(plan, dry_run=True)


def test_attached_libraries_are_listed_with_the_applied_changes():
    plan = _plan()
    applied = _applied(plan)
    assert "type library" not in plan_markdown(plan, applied=applied)
    applied.attached_libraries = ["ws2_32.dll", "mfc42.dll"]
    line = ("type library(ies) attached to type the imports: ws2_32.dll, mfc42.dll (Revert Resolved Names cannot "
            "detach them)")
    assert "* " + line.replace("_", "\\_") in plan_markdown(plan, applied=applied)
    assert f"applied: {line}" in plan_text(plan, applied=applied)


def test_revert_reports_libraries_that_stay_attached():
    line = ("type library(ies) attached by Ordinal Resolver stay attached, because Binary Ninja cannot detach a "
            "type library: ws2_32.dll")
    escaped = "* " + line.replace("_", "\\_")
    result = RevertResult(restored=2, libraries_kept=["ws2_32.dll"])
    assert f"* 2 placeholder name(s) restored\n{escaped}\n" in revert_markdown(result)  # one list
    assert f"  {line}" in revert_text(result)
    alone = RevertResult(libraries_kept=["ws2_32.dll"])  # nothing else was recorded
    assert escaped in revert_markdown(alone) and f"  {line}" in revert_text(alone)
    assert "type library" not in revert_markdown(RevertResult(restored=2))


def test_readme_states_the_conflict_cap_of_both_report_forms():
    # The plain-text report lists every row of the other tables, but caps "Sources disagree" like the Markdown.
    from pathlib import Path

    readme = " ".join((Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8").split())
    assert ("the plain-text form of the report lists them all, except the disagreeing sources, which both forms "
            f"cap at {MAX_CONFLICT_ROWS} rows") in readme
    conflicts = [Conflict("ws2_32", n, "a", "", "b", "") for n in range(MAX_CONFLICT_ROWS + 1)]
    plain = plan_text(_plan(), conflicts=conflicts)
    assert plain.count(": used a (-), ignored b (-)") == MAX_CONFLICT_ROWS and "... and 1 more" in plain
