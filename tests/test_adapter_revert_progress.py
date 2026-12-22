"""Revert progress and cancellation, export progress, and the note when the import tables cannot be read."""

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver import plugin
from ordinal_resolver.core.report import revert_markdown, revert_text
from ordinal_resolver.core.results import RevertResult
from ordinal_resolver.map_files import save_map_file
from ordinal_resolver.core.ordinal_map import MapDocument, MapTable
from fake_views import BASE, EXTERN, IAT, make_view, names_at
from pe_synth import TEXT_RVA, Export, build_pe, named
from pdb_synth import GUID, build_pdb, public
from sample_maps import options
from sample_maps import path as sample_map

PLACEHOLDERS = {IAT: "Ordinal_WS2_32_23", IAT + 4: "Ordinal_WS2_32_19"}


def resolved_view():
    bv = make_view()
    outcome = adapter.resolve_view(bv, options())
    assert outcome.applied.renamed == 6
    return bv


def stop_after(count):
    polls = []

    def should_stop():
        polls.append(1)
        return len(polls) > count

    return should_stop


# ------------------------------------------------------------------ revert: cancellation between records


def test_revert_cancelled_before_the_first_record_changes_nothing():
    bv = resolved_view()
    before = (adapter.revertible(bv), bv.query_metadata(adapter.STATE_KEY))
    result = adapter.revert(bv, should_stop=lambda: True)
    assert result.cancelled and (result.attempted, result.total, result.restored) == (0, 6, 0)
    assert (adapter.revertible(bv), bv.query_metadata(adapter.STATE_KEY)) == before
    assert names_at(bv, bn.SymbolType.ImportAddressSymbol)[IAT] != "Ordinal_WS2_32_23"


def test_revert_cancelled_mid_way_keeps_the_rest_for_a_second_revert():
    bv = resolved_view()
    records, tags = adapter.revertible(bv)
    assert (records, tags) == (6, adapter.revertible(bv)[1]) and tags > 0
    groups = bv.undo_groups
    first = adapter.revert(bv, should_stop=stop_after(2))
    assert first.cancelled and (first.attempted, first.total, first.restored) == (2, 6, 2)
    assert first.tags_removed == 0 and first.libraries_kept == []
    assert bv.undo_groups == groups + 1  # what was done is one undo step
    assert adapter.revertible(bv) == (4, tags)  # the newest two are gone, the tags stay
    second = adapter.revert(bv)
    assert not second.cancelled and (second.attempted, second.total, second.restored) == (4, 4, 4)
    assert second.tags_removed == tags and adapter.revertible(bv) == (0, 0)
    for address, name in PLACEHOLDERS.items():
        assert names_at(bv, bn.SymbolType.ImportAddressSymbol)[address] == name
    assert names_at(bv, bn.SymbolType.ExternalSymbol)[EXTERN] == "Ordinal_WS2_32_23"


def test_revert_that_is_never_stopped_is_a_full_revert():
    bv = resolved_view()
    result = adapter.revert(bv, should_stop=lambda: False)
    assert not result.cancelled and (result.attempted, result.total, result.restored) == (6, 6, 6)
    assert adapter.revertible(bv) == (0, 0)


def test_cancelled_revert_reports_a_state_it_could_not_write(monkeypatch):
    bv = resolved_view()
    monkeypatch.setattr(adapter, "_store_state", lambda bv, **parts: "state too large")
    result = adapter.revert(bv, should_stop=stop_after(1))
    assert result.cancelled and result.errors == ["state too large"]


def test_tags_only_revert_ignores_a_stop_request():
    bv = resolved_view()
    adapter._store_state(bv, renames=[])
    result = adapter.revert(bv, should_stop=lambda: True)
    assert not result.cancelled and result.tags_removed > 0 and adapter.revertible(bv) == (0, 0)


def test_revert_progress_texts():
    bv = resolved_view()
    texts = []
    adapter.revert(bv, progress=texts.append)
    assert texts == ["reverting 1 of 6 rename(s)", "reverting 6 of 6 rename(s)"]
    many = []
    bv = resolved_view()
    records = adapter._load_records(bv)
    adapter._store_state(bv, renames=records * 9)  # 54 records, most of them already reverted by then
    adapter.revert(bv, progress=many.append)
    assert many == [f"reverting {n} of 54 rename(s)" for n in (1, 26, 51, 54)]


def test_task_hooks_apply_only_while_installed():
    bv = resolved_view()
    texts = []
    with adapter.task_hooks(bv, lambda: True, texts.append):
        assert adapter.revert(bv).cancelled
        # Hooks passed to the call replace the installed ones (here: no stop request at all).
        assert not adapter.revert(bv, progress=texts.append).cancelled
    assert texts == ["reverting 1 of 6 rename(s)", "reverting 6 of 6 rename(s)"]
    assert adapter._task_hooks_of(bv) == (None, None)


def test_task_hooks_are_removed_when_the_revert_raises():
    bv = resolved_view()
    with pytest.raises(RuntimeError):
        with adapter.task_hooks(bv, lambda: True):
            raise RuntimeError("boom")
    assert adapter._task_hooks_of(bv) == (None, None)


def test_cancelled_revert_reports():
    result = RevertResult(restored=2, cancelled=True, attempted=2, total=6)
    expected = ("Cancelled after 2 of 6 recorded rename(s): restored 2 placeholder name(s). The rest and the tags "
                "are still recorded; run Revert Resolved Names again to finish.")
    assert expected in revert_text(result)
    assert "Cancelled after 2 of 6 recorded rename(s)" in revert_markdown(result)
    nothing = RevertResult(cancelled=True, total=6)
    assert "Cancelled after 0 of 6" in revert_text(nothing) and "Nothing to revert" not in revert_text(nothing)


# ------------------------------------------------------------------ the plugin's revert task


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    bn.Settings().set_string_list("ordinal_resolver.mapPaths", [sample_map()])


def logged(text, level=None):
    return any(text in t and (level is None or level == lvl) for lvl, t, _g in bn.LOG)


def test_the_revert_task_can_be_cancelled(registered, monkeypatch):
    bv = make_view()
    plugin.resolve_command(bv)
    monkeypatch.setattr(bn.BackgroundTaskThread, "start", lambda self: None)  # started, not yet run
    task = plugin.revert_command(bv)
    assert task.can_cancel
    task.cancel()
    task.run()
    assert task.result.cancelled and task.result.attempted == 0 and adapter.count_records(bv) == 6
    assert logged("cancelled after 0 of 6; the rest stay recorded, revert again to finish", "info")
    assert "Cancelled after 0 of 6" in task.report
    assert adapter.is_busy(bv) is None and adapter._task_hooks_of(bv) == (None, None)


def test_the_revert_task_shows_progress(registered):
    bv = make_view()
    plugin.resolve_command(bv)
    task = plugin.revert_command(bv)
    assert not task.result.cancelled and task.result.restored == 6
    assert "Ordinal Resolver: reverting 1 of 6 rename(s)" in task.progress_history
    assert "Ordinal Resolver: reverting 6 of 6 rename(s)" in task.progress_history


# ------------------------------------------------------------------ export progress


def test_export_reports_each_step(tmp_path):
    built = build_pe([named(1, "Named"), Export(2, rva=TEXT_RVA + 0x10)], dll_name="vendor.dll",
                     codeview=(GUID.bytes_le, 1, "vendor.pdb"))
    dll = tmp_path / "vendor.dll"
    dll.write_bytes(built.data)
    (tmp_path / "vendor.pdb").write_bytes(build_pdb([public("_Two@0", 1, 0x10)],
                                                    sections=(TEXT_RVA, built.rvas["edata"])))
    texts = []
    adapter.export_map(str(dll), str(tmp_path / "out.json"), pdb_path=str(tmp_path / "vendor.pdb"),
                       progress=texts.append)
    assert texts == ["reading vendor.dll", "reading the public symbols of vendor.pdb", "writing out.json"]
    deffile = tmp_path / "widgets.def"
    deffile.write_text("LIBRARY widgets\nEXPORTS\n  Spin @1\n", encoding="ascii")
    texts.clear()
    adapter.export_map(str(deffile), str(tmp_path / "widgets.json"), progress=texts.append)
    assert texts == ["reading widgets.def", "writing widgets.json"]


def test_the_export_task_shows_progress(registered, tmp_path):
    dll = tmp_path / "net.dll"
    dll.write_bytes(build_pe([named(77, "FromTheDll")], dll_name="net.dll").data)
    bn.queue_response("get_open_filename_input", str(dll))
    bn.queue_response("get_save_filename_input", str(tmp_path / "net.json.gz"))
    task = plugin.export_map_command(make_view())
    assert task.summary.entries == 1
    assert task.progress_history[-2:] == ["Ordinal Resolver: reading net.dll", "Ordinal Resolver: writing net.json.gz"]


# ------------------------------------------------------------------ the import tables could not be read


NOTE = ("; imports by ordinal were recognised only from IAT slots without a relocation, so names Binary Ninja "
        "assigned may not have been checked")


def bare_view():
    bare = bn.BinaryView(b"\0" * 0x8000, start=BASE)  # no Raw parent
    bare.add_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "Ordinal_WS2_32_23",
                                   namespace="WS2_32", ordinal=23))
    return bare


def test_a_view_without_a_raw_parent_is_reported_once():
    bv = bare_view()
    warnings = []
    adapter.collect_import_symbols(bv, warnings)
    assert warnings == ["import tables not read: the view has no raw parent view" + NOTE]
    assert logged(warnings[0], "warn")
    outcome = adapter.resolve_view(bare_view(), options(), dry_run=True)
    assert outcome.sources.errors.count("import tables not read: the view has no raw parent view" + NOTE) == 1


def test_without_a_warnings_list_the_reason_is_only_debug_logged():
    bn.LOG.clear()
    assert adapter.import_slots(bare_view()) is None
    assert logged("import tables not read: the view has no raw parent view", "debug")
    assert not any(level == "warn" for level, _t, _g in bn.LOG)


def test_views_with_readable_import_tables_get_no_note():
    warnings = []
    adapter.collect_import_symbols(make_view(), warnings)
    assert not any("import tables not read" in w for w in warnings)


def test_no_note_when_no_iat_slot_needs_the_tables():
    bare = bn.BinaryView(b"\0" * 0x8000, start=BASE)
    bare.add_auto_symbol(bn.Symbol(bn.SymbolType.ExternalSymbol, EXTERN, "Ordinal_WS2_32_23", ordinal=23))
    warnings = []
    adapter.collect_import_symbols(bare, warnings)
    assert warnings == []


class _Parent:
    def __init__(self, start=0, length=0x100, fail=None, result=None):
        self.start, self.length, self._fail, self._result = start, length, fail, result

    def read(self, address, length):
        if self._fail is not None:
            raise self._fail
        return self._result


class _View:
    def __init__(self, parent=None, error=None):
        self._parent, self._error = parent, error

    @property
    def parent_view(self):
        if self._error is not None:
            raise self._error
        return self._parent


@pytest.mark.parametrize("view, reason", [
    (_View(error=AttributeError("no parent_view")), "the view has no readable parent view (no parent_view)"),
    (_View(_Parent(fail=OSError("disk gone"))), "disk gone"),
    (_View(_Parent(result=b"MZ")), "reading the file's 256 bytes returned 2"),
    (_View(_Parent(result=None)), "reading the file's 256 bytes returned no data"),
    (_View(_Parent(result=b"\0" * 0x100)), None),  # not a PE file: the parser's message
    (_View(_Parent(length=0)), "the file is 0 bytes (at most 536870912 are read)"),
])
def test_every_reason_is_named(view, reason):
    warnings = []
    assert adapter.import_slots(view, warnings) is None
    assert len(warnings) == 1 and warnings[0].startswith("import tables not read: ") and warnings[0].endswith(NOTE)
    if reason is not None:
        assert warnings[0] == f"import tables not read: {reason}" + NOTE


def test_a_file_over_the_size_limit_is_reported(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_IMAGE_BYTES", 16)
    warnings = []
    assert adapter.import_slots(make_view(), warnings) is None
    assert len(warnings) == 1 and "bytes (at most 16 are read)" in warnings[0]


def test_map_documents_are_unaffected(tmp_path):
    # A sanity check that the note does not disturb a normal resolve with map files.
    path = tmp_path / "x.json"
    save_map_file(path, MapDocument.create([MapTable.create("ws2_32", "any", {23: "socket"})]))
    outcome = adapter.resolve_view(make_view(), adapter.Options(map_paths=(str(path),)), dry_run=True)
    assert not any("import tables not read" in e for e in outcome.sources.errors)
