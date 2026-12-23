"""Disagreements about folded-code ordinals (candidate lists) are recorded as conflicts."""

from ordinal_resolver.core.ordinal_map import Conflict, OrdinalMap
from ordinal_resolver.core.planner import RenamePlan
from ordinal_resolver.core.report import plan_markdown, plan_text


def folded(names, origin, module="mfc42", ordinal=5):
    result = OrdinalMap()
    result.add_candidates(module, ordinal, names, origin=origin)
    return result


def named_map(name, origin, module="mfc42", ordinal=5):
    result = OrdinalMap()
    result.add(module, ordinal, name, origin=origin)
    return result


def test_differing_candidate_lists_are_a_conflict_and_the_first_list_is_kept():
    target = folded(["B", "A"], "first")
    conflicts = []
    assert target.update_from(folded(["C", "A"], "second"), conflicts=conflicts) == 0
    assert conflicts == [Conflict("mfc42", 5, "A | B", "first", "A | C", "second")]
    assert target.candidates("mfc42", 5) == ("B", "A") and target.candidate_origin("mfc42", 5) == "first"


def test_equal_candidate_sets_in_another_order_are_no_conflict():
    target = folded(["A", "B", "C"], "first")
    conflicts = []
    target.update_from(folded(["C", "B", "A"], "second"), conflicts=conflicts)
    assert conflicts == []


def test_a_name_that_is_not_among_the_later_candidates_is_a_conflict():
    target = named_map("Exact", "first")
    conflicts = []
    target.update_from(folded(["A", "B"], "second"), conflicts=conflicts)
    assert conflicts == [Conflict("mfc42", 5, "Exact", "first", "A | B", "second")]
    assert target.lookup("mfc42", 5) == "Exact"


def test_a_name_among_the_later_candidates_is_no_conflict():
    target = named_map("B", "first")
    conflicts = []
    target.update_from(folded(["A", "B"], "second"), conflicts=conflicts)
    assert conflicts == []


def test_a_later_name_outside_the_earlier_candidates_is_used_and_reported():
    target = folded(["A", "B"], "first")
    conflicts = []
    assert target.update_from(named_map("Other", "second"), conflicts=conflicts) == 1
    # A name beats candidates, so the later source's name is the one used.
    assert conflicts == [Conflict("mfc42", 5, "Other", "second", "A | B", "first")]
    assert target.lookup("mfc42", 5) == "Other"


def test_a_later_name_among_the_earlier_candidates_is_no_conflict():
    target = folded(["A", "B"], "first")
    conflicts = []
    target.update_from(named_map("A", "second"), conflicts=conflicts)
    assert conflicts == []


def test_a_source_holding_both_a_name_and_candidates_does_not_disagree_with_itself():
    source = folded(["A", "B"], "one")
    source.add("mfc42", 5, "Elsewhere", origin="one")
    conflicts = []
    target = OrdinalMap()
    target.update_from(source, conflicts=conflicts)
    assert conflicts == []
    assert target.lookup("mfc42", 5) == "Elsewhere" and target.candidates("mfc42", 5) == ("A", "B")


def test_an_earlier_name_is_compared_with_the_later_candidates_even_when_the_names_disagree():
    target = named_map("Kept", "first")
    source = folded(["A", "B"], "second")
    source.add("mfc42", 5, "Dropped", origin="second")
    conflicts = []
    target.update_from(source, conflicts=conflicts)
    assert sorted(conflicts, key=lambda c: c.other) == [
        Conflict("mfc42", 5, "Kept", "first", "A | B", "second"),
        Conflict("mfc42", 5, "Kept", "first", "Dropped", "second"),
    ]


def test_an_earlier_name_wins_over_both_candidate_lists():
    target = folded(["A", "B"], "first")
    target.add("mfc42", 5, "Name", origin="first")
    conflicts = []
    target.update_from(folded(["C", "D"], "second"), conflicts=conflicts)
    # The name is what is used, so it is what the later candidates disagree with.
    assert conflicts == [Conflict("mfc42", 5, "Name", "first", "C | D", "second")]


def test_origin_override_is_used_for_candidate_conflicts():
    target = folded(["A", "B"], "first")
    conflicts = []
    target.update_from(folded(["A", "C"], "ignored"), origin="forced", conflicts=conflicts)
    assert conflicts == [Conflict("mfc42", 5, "A | B", "first", "A | C", "forced")]


def test_no_candidate_conflicts_when_overwriting_or_not_collecting():
    target = folded(["A", "B"], "first")
    conflicts = []
    target.update_from(folded(["A", "C"], "second"), overwrite=True, conflicts=conflicts)
    assert conflicts == [] and target.candidates("mfc42", 5) == ("A", "C")
    target = named_map("X", "first")
    target.update_from(folded(["A", "C"], "second"))  # no list: nothing collected, nothing raised
    target.update_from(named_map("Y", "second"))
    assert target.lookup("mfc42", 5) == "X"


def test_candidate_conflicts_in_other_modules_or_ordinals_are_independent():
    target = folded(["A", "B"], "first")
    conflicts = []
    target.update_from(folded(["C", "D"], "second", ordinal=6), conflicts=conflicts)
    target.update_from(folded(["C", "D"], "second", module="mfc140u"), conflicts=conflicts)
    assert conflicts == []


def test_candidate_conflicts_appear_in_both_reports():
    conflict = Conflict("mfc42", 5, "A | B", "first.lib", "A | C", "second.lib")
    plan = RenamePlan((), (), 0)
    markdown = plan_markdown(plan, conflicts=[conflict])
    assert "## Sources disagree" in markdown and "A \\| B" in markdown and "A \\| C" in markdown
    text = plan_text(plan, conflicts=[conflict])
    assert "mfc42!#5: used A | B (first.lib), ignored A | C (second.lib)" in text


def test_differing_candidate_lists_are_reported_when_a_name_is_kept_too():
    target = OrdinalMap()
    target.add("mfc42", 5, "X", origin="first")
    target.add_candidates("mfc42", 5, ["X", "Y"], origin="first")
    conflicts = []
    target.update_from(folded(["X", "Z"], "second"), conflicts=conflicts)
    assert conflicts == [Conflict("mfc42", 5, "X | Y", "first", "X | Z", "second")]
    assert target.lookup("mfc42", 5) == "X" and target.candidates("mfc42", 5) == ("X", "Y")


def test_a_kept_name_with_equal_candidate_sets_is_no_conflict():
    target = OrdinalMap()
    target.add("mfc42", 5, "X", origin="first")
    target.add_candidates("mfc42", 5, ["X", "Y"], origin="first")
    conflicts = []
    target.update_from(folded(["Y", "X"], "second"), conflicts=conflicts)
    assert conflicts == []
