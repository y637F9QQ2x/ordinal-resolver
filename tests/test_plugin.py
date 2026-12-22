import os

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver import plugin
from ordinal_resolver.core.report import _cell
from ordinal_resolver.map_files import load_map_file
from pdb_synth import GUID, archive, build_pdb, member, public, short_import
from pe_synth import TEXT_RVA, Export, build_pe, named
from fake_views import EXTERN, IAT, make_view
from sample_maps import path as sample_map

RESOLVE = "Ordinal Resolver\\Resolve Ordinal Imports"
USING_DLL = "Ordinal Resolver\\Resolve Ordinal Imports Using DLL..."
PREVIEW = "Ordinal Resolver\\Preview Ordinal Imports"
REVERT = "Ordinal Resolver\\Revert Resolved Names"
EXPORT = "Ordinal Resolver\\Export Ordinal Map From DLL or Import Library..."


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    return {c["name"]: c for c in bn.PluginCommand.registered}


@pytest.fixture
def configured(registered):
    """Registered, with the synthetic sample map in 'Extra ordinal maps' (no maps are bundled)."""
    bn.Settings().set_string_list("ordinal_resolver.mapPaths", [sample_map()])
    return registered


@pytest.fixture
def ui():
    bn.STATE["ui"] = True
    yield
    bn.STATE["ui"] = False


def messages(text):
    return [m for m in bn.MESSAGES if text in m[1]]


def logged(text, level=None):
    return any(text in t and (level is None or level == lvl) for lvl, t, _g in bn.LOG)


# ------------------------------------------------------------------ settings


def test_register_settings_and_defaults(registered):
    settings = bn.Settings()
    assert plugin.SETTINGS_GROUP == "ordinal_resolver" and settings._groups == {"ordinal_resolver": "Ordinal Resolver"}
    for name, props in plugin.SETTINGS:
        assert settings.contains(f"ordinal_resolver.{name}")
        assert not settings.contains(f"ordinalResolver.{name}")  # the old group is not shown a second time
        assert props["description"] and props["title"]
        # The key of version 1.0.1 and earlier stays readable through the schema's "aliases" property.
        assert settings._schema[f"ordinal_resolver.{name}"]["aliases"] == [f"ordinalResolver.{name}"]
    assert plugin.read_options() == adapter.Options()
    assert [name for name, _props in plugin.SETTINGS] == [
        "mapPaths", "dllSearchPaths", "searchNextToBinary", "moduleAliases", "applyTypes", "addComments", "addTags",
        "foldedOrdinals", "renameMismatched", "autoResolve", "showReport"]
    assert "No maps are bundled" in dict(plugin.SETTINGS)["mapPaths"]["description"]


def test_settings_saved_by_earlier_versions_are_carried_over(monkeypatch):
    # Version 1.0.1 stored its settings under ordinalResolver.<setting>; they must survive the rename.
    view = make_view()
    bn.Settings.load_stored("ordinalResolver.mapPaths", [sample_map()])
    bn.Settings.load_stored("ordinalResolver.autoResolve", True)
    bn.Settings.load_stored("ordinalResolver.foldedOrdinals", "first")
    bn.Settings.load_stored("ordinalResolver.applyTypes", False, view)  # a per-view value in a database
    bn.Settings.load_stored("ordinalResolver.useBundledMaps", False)  # a setting that no longer exists
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    options = plugin.read_options(view)
    assert options.map_paths == (sample_map(),) and options.folded == "first" and options.apply_types is False
    assert plugin.read_options().apply_types is True  # the per-view value stays with its view
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    callback(view)  # 'Resolve automatically' and 'Extra ordinal maps' kept their values: the view is resolved
    assert view.get_symbol_at(IAT).raw_name == "socket" and view.get_data_var_at(IAT) is None  # untyped, per view
    # A value saved under the new key wins over the old one; adding a map keeps the old list.
    settings = bn.Settings()
    settings.set_string_list("ordinal_resolver.mapPaths", settings.get_string_list("ordinal_resolver.mapPaths")
                             + ["new.json"])
    assert plugin.read_options().map_paths == (sample_map(), "new.json")
    settings.set_string("ordinal_resolver.foldedOrdinals", "report")
    assert plugin.read_options().folded == "report"
    # Like Binary Ninja, the stored values now live under the new keys only.
    assert not [key for key, _scope in bn.Settings._values if key.startswith("ordinalResolver.")
                and key != "ordinalResolver.useBundledMaps"]


def test_old_keys_met_after_registration_are_carried_over_too(registered):
    # A database (resource scope) or project opened later may still hold values under the old keys.
    view = make_view()
    bn.Settings.load_stored("ordinalResolver.addTags", False, view)
    bn.Settings.load_stored("ordinalResolver.dllSearchPaths", ["dlls"])
    options = plugin.read_options(view)
    assert options.add_tags is False and options.dll_search_paths == ("dlls",)
    assert plugin.read_options().add_tags is True


def test_a_value_under_the_new_key_wins_over_the_old_one(monkeypatch):
    bn.Settings.load_stored("ordinalResolver.showReport", False)
    bn.Settings.load_stored("ordinal_resolver.showReport", True)
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    assert plugin.read_options().show_report is True


def test_registering_twice_changes_nothing(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    settings = bn.Settings()
    settings.set_bool("ordinal_resolver.addTags", False)
    schema = dict(settings._schema)
    plugin._register_settings()
    plugin.register()
    assert settings._schema == schema and settings.get_bool("ordinal_resolver.addTags") is False
    assert len(bn.PluginCommand.registered) == len(plugin._COMMANDS)


def test_options_follow_settings(registered):
    settings = bn.Settings()
    bv = make_view()
    settings.set_bool("ordinal_resolver.applyTypes", False, bv)
    settings.set_string_list("ordinal_resolver.mapPaths", ["a.json", " ", ""])
    settings.set_string_list("ordinal_resolver.dllSearchPaths", ["C:/dlls"])
    settings.set_string_list("ordinal_resolver.moduleAliases", ["ws2_old = ws2_32", "broken", "=x"])
    settings.set_string("ordinal_resolver.foldedOrdinals", "first")
    for key in ("addTags", "searchNextToBinary", "renameMismatched"):
        settings.set_bool(f"ordinal_resolver.{key}", key != "addTags")
    options = plugin.read_options(bv)
    assert options.apply_types is False and options.add_comments is True
    assert options.map_paths == ("a.json",) and options.dll_search_paths == ("C:/dlls",)
    assert options.module_aliases == (("ws2_old", "ws2_32"),) and options.folded == "first"
    assert options.add_tags is False and options.search_binary_location and options.rename_mismatched
    assert logged("module alias 'broken' ignored", "warn") and logged("module alias '=x' ignored")
    assert plugin.read_options().apply_types is True  # the per-view value stays with that view
    settings.set_string("ordinal_resolver.foldedOrdinals", "nonsense")
    assert plugin.read_options().folded == "report"


def test_mangled_type_extraction_follows_the_analysis_setting(registered):
    settings = bn.Settings()
    settings.register_group("analysis", "Analysis")
    settings.register_setting(plugin.MANGLED_TYPES_SETTING, '{"title": "t", "type": "boolean", "default": true, '
                                                            '"description": "d"}')
    assert plugin.read_options().demangled_types is True
    settings.set_bool(plugin.MANGLED_TYPES_SETTING, False)
    assert plugin.read_options().demangled_types is False


def test_options_without_registered_settings_use_defaults():
    assert plugin.read_options() == adapter.Options()


def test_unreadable_setting_falls_back_to_default(registered, monkeypatch):
    def broken(self, key, resource=None):
        raise RuntimeError("settings backend failure")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    assert plugin.read_options().apply_types is True
    assert logged("unreadable")


def test_failed_setting_registration_is_logged(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, props: False)
    plugin.register()
    assert sum("could not be registered" in text for _l, text, _g in bn.LOG) == len(plugin.SETTINGS)


# ------------------------------------------------------------------ validity and the busy guard


def test_command_validity(registered):
    pe = make_view()
    elf = bn.BinaryView(b"", view_type="ELF")
    for name, command in registered.items():
        assert command["is_valid"](None) is False
        if name == EXPORT:
            assert command["is_valid"](elf) is True
        else:
            assert command["is_valid"](pe) is True and command["is_valid"](elf) is False
    assert adapter.begin_work(pe, "resolving")
    try:
        assert registered[RESOLVE]["is_valid"](pe) is False and registered[EXPORT]["is_valid"](pe) is True
    finally:
        adapter.end_work(pe)
    assert registered[RESOLVE]["is_valid"](pe) is True


def test_a_second_task_on_a_busy_view_is_refused(registered, ui):
    bv = make_view()
    assert adapter.begin_work(bv, "reverting")
    try:
        assert plugin.resolve_command(bv) is None and plugin.preview_command(bv) is None
    finally:
        adapter.end_work(bv)
    assert messages("Ordinal Resolver is still reverting in this view")
    assert bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"


def test_the_busy_flag_is_released_when_starting_fails(registered, monkeypatch):
    bv = make_view()

    def refuse(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin.ResolveTask, "start", refuse)
    with pytest.raises(RuntimeError):
        plugin._start(plugin.ResolveTask(bv, adapter.Options()), "resolving")
    assert adapter.is_busy(bv) is None


# ------------------------------------------------------------------ resolving and previewing


def test_resolve_command_renames_and_reports(configured):
    bv = make_view()
    task = configured[RESOLVE]["action"](bv)
    assert task.finished and task.outcome.applied.renamed == 6 and adapter.is_busy(bv) is None
    assert bv.get_symbol_at(IAT).raw_name == "socket"
    (view, title, markdown, plain), = bn.REPORTS
    assert view is bv and title == "Ordinal Resolver"
    assert "Resolved 3 of 4 ordinal import(s): renamed 6 of 6 symbol(s); 1 import(s) left unresolved." in markdown
    assert "## Renamed" in markdown and "| renamed |" in markdown and "## Applied" in markdown
    assert "socket" in plain and task.report == markdown
    assert logged("renamed 6 symbol(s)")


def test_report_can_be_disabled(configured):
    bn.Settings().set_bool("ordinal_resolver.showReport", False)
    task = plugin.resolve_command(make_view())
    assert task.outcome.applied.renamed == 6 and bn.REPORTS == [] and task.report is None


def test_rerun_report_mentions_earlier_renames(configured):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    plugin.resolve_command(bv)
    plugin.resolve_command(bv)
    assert "2 symbol(s) had already been renamed by Ordinal Resolver" in bn.REPORTS[-1][2]


def test_preview_command_changes_nothing(configured):
    bn.Settings().set_bool("ordinal_resolver.showReport", False)  # a preview always reports
    bv = make_view()
    task = configured[PREVIEW]["action"](bv)
    assert task.outcome.applied is None and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"
    (_view, title, markdown, _plain), = bn.REPORTS
    assert title == "Ordinal Resolver: preview" and "Nothing was changed" in markdown
    assert "## Would be renamed" in markdown and "## Renamed" not in markdown
    assert logged("preview: 6 ordinal import symbol(s) can be resolved")
    assert task.follow_up is None and bn.MESSAGES == []  # no UI: no question


def test_preview_offers_to_apply(configured, ui):
    bv = make_view()
    task = plugin.preview_command(bv)
    # The question counts imports like the report above it (3 imports, each an IAT slot and an extern symbol).
    assert "3 of 4 ordinal import(s) can be resolved (6 symbol(s))" in bn.REPORTS[0][2]
    assert messages("Apply these renames now: 3 import(s), 6 symbol(s)?")
    assert task.follow_up is not None and task.follow_up.outcome.applied.renamed == 6
    assert bv.get_symbol_at(IAT).raw_name == "socket" and adapter.is_busy(bv) is None


def test_preview_apply_can_be_declined(configured, ui):
    bv = make_view()
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    task = plugin.preview_command(bv)
    assert task.follow_up is None and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"


def test_preview_without_resolvable_imports_asks_nothing(registered, ui):
    bv = make_view(imports=(("WS2_32.dll", 77),))
    plugin.preview_command(bv)
    assert not messages("Apply these")


def test_failures_inside_the_task_are_logged(registered, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "resolve_view", explode)
    bv = make_view()
    task = plugin.resolve_command(bv)
    assert task.finished and task.outcome is None and bn.REPORTS == [] and adapter.is_busy(bv) is None
    assert logged("boom", "error")
    assert bn.MESSAGES == []  # headless: the log is all there is


@pytest.mark.parametrize("command,text", [
    ("resolve_command", "Resolving ordinal imports failed: RuntimeError: boom"),
    ("preview_command", "Previewing ordinal imports failed: RuntimeError: boom"),
])
def test_failures_inside_the_task_are_shown_in_the_ui(registered, ui, monkeypatch, command, text):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "resolve_view", explode)
    bv = make_view()
    getattr(plugin, command)(bv)
    ((_title, message, buttons, icon),) = bn.MESSAGES
    assert message.startswith(text) and "Log pane" in message and "'Ordinal Resolver'" in message
    assert (buttons, icon) == (bn.MessageBoxButtonSet.OKButtonSet, bn.MessageBoxIcon.ErrorIcon)
    assert logged(text.split(":")[0].lower(), "error") and adapter.is_busy(bv) is None


def test_revert_failures_are_shown_in_the_ui(configured, ui, monkeypatch):
    bv = make_view()
    plugin.resolve_command(bv)
    bn.MESSAGES.clear()

    def explode(view):
        raise RuntimeError("database locked")

    monkeypatch.setattr(adapter, "revert", explode)
    task = plugin.revert_command(bv)
    assert task.result is None and adapter.is_busy(bv) is None
    errors = [m for m in bn.MESSAGES if m[3] == bn.MessageBoxIcon.ErrorIcon]
    assert len(errors) == 1
    assert errors[0][1].startswith("Reverting resolved names failed: RuntimeError: database locked")


def test_a_failing_message_box_does_not_hide_the_error(registered, ui, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    def no_box(*args, **kwargs):
        raise RuntimeError("UI gone")

    monkeypatch.setattr(adapter, "resolve_view", explode)
    monkeypatch.setattr(bn, "show_message_box", no_box)
    task = plugin.resolve_command(make_view())
    assert task.finished and logged("resolving ordinal imports failed", "error")


def test_apply_problems_are_logged(configured, monkeypatch):
    bv = make_view()

    def refuse(sym):
        raise RuntimeError("read-only")

    monkeypatch.setattr(bv, "define_user_symbol", refuse)
    plugin.resolve_command(bv)
    assert sum(level == "warn" and "read-only" in text for level, text, _g in bn.LOG) == 6
    assert "failed: read-only" in bn.REPORTS[0][2]


def test_cancelled_runs_say_so(configured, monkeypatch):
    # Cancel is pressed once the rename step has begun (earlier steps poll it too, see below).
    monkeypatch.setattr(plugin.ResolveTask, "cancelled", property(lambda self: "renaming" in self.progress))
    task = plugin.resolve_command(make_view())
    assert task.outcome.applied.cancelled and logged("(cancelled after 0 of 6)")
    assert "not renamed (cancelled)" in task.report


def test_a_cancel_before_the_rename_step_shows_no_report(registered, monkeypatch, ui):
    monkeypatch.setattr(plugin.ResolveTask, "cancelled", property(lambda self: True))
    bv = make_view()
    for command in (plugin.resolve_command, plugin.preview_command):
        task = command(bv)
        assert task.outcome.cancelled and task.outcome.applied is None and task.report is None
        assert task.follow_up is None and adapter.is_busy(bv) is None
    assert bn.REPORTS == [] and bn.MESSAGES == [] and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"
    assert logged("resolve cancelled before the rename step; nothing was changed")
    assert logged("preview cancelled before the rename step; nothing was changed")


def test_report_falls_back_to_the_global_function(registered, monkeypatch):
    bv = make_view()

    def no_ui(*args):
        raise RuntimeError("no UI")

    monkeypatch.setattr(bv, "show_markdown_report", no_ui)
    plugin.resolve_command(bv)
    assert bn.REPORTS and bn.REPORTS[0][0] is None


def test_task_reports_progress(configured):
    task = plugin.resolve_command(make_view())
    assert task.progress_history == [
        "Ordinal Resolver: resolving ordinal imports",
        "Ordinal Resolver: collecting import symbols",
        "Ordinal Resolver: loading ordinal maps for 2 module(s)",
        "Ordinal Resolver: renaming 6 symbol(s)",
    ]
    assert plugin.preview_command(make_view()).progress_history[0] == "Ordinal Resolver: previewing ordinal imports"


# ------------------------------------------------------------------ Resolve Ordinal Imports Using DLL...


def write(tmp_path, name, exports, dll_name, **kwargs):
    path = tmp_path / name
    path.write_bytes(build_pe(exports, dll_name=dll_name, **kwargs).data)
    return str(path)


def test_resolve_with_dll(registered, tmp_path):
    command = registered[USING_DLL]["action"]
    bv = make_view()
    assert command(bv) is None and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"  # cancelled dialog
    dll = write(tmp_path, "ws2_32.dll", [named(77, "WSAFromTheDll")], "WS2_32.dll")
    bn.queue_response("get_open_filename_input", dll)
    task = command(bv)
    assert bv.get_symbol_at(IAT + 12).raw_name == "WSAFromTheDll"
    assert task.outcome.sources.descriptions[0].startswith(dll)
    assert bn.PROMPTS[-1][1][1] == plugin.DLL_FILTER
    # The Source column names the DLL that supplied the name.
    assert "| " + _cell(dll) + " | renamed |" in task.report


def test_unreadable_chosen_files_are_reported(registered, tmp_path, ui):
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.dll"))
    bv = make_view()
    task = registered[USING_DLL]["action"](bv)
    assert task.outcome is None and task.report is None and adapter.is_busy(bv) is None
    assert messages("Cannot use missing.dll") and logged("missing.dll", "error")


def test_chosen_dll_of_another_architecture_needs_confirmation(registered, tmp_path, ui):
    dll = write(tmp_path, "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    bv = make_view()  # x86
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    declined = plugin.resolve_with_dll_command(bv)
    assert declined.outcome is None and declined.allow_arch_mismatch is False and adapter.is_busy(bv) is None
    assert messages("ws2_32.dll is a x64 DLL, but this view is x86")
    assert bv.get_symbol_at(IAT + 12).raw_name == "Ordinal_WS2_32_77"
    bn.queue_response("get_open_filename_input", dll)
    task = plugin.resolve_with_dll_command(bv)  # the default answer is Yes
    assert task.allow_arch_mismatch is True and bv.get_symbol_at(IAT + 12).raw_name == "From64"
    assert any("used anyway as you confirmed" in e for e in task.outcome.sources.errors)


def test_chosen_dll_of_another_architecture_is_not_used_headless(registered, tmp_path):
    dll = write(tmp_path, "ws2_32.dll", [named(77, "From64")], "WS2_32.dll", pe32_plus=True)
    bv = make_view()
    bn.queue_response("get_open_filename_input", dll)
    task = plugin.resolve_with_dll_command(bv)
    assert bv.get_symbol_at(IAT + 12).raw_name == "Ordinal_WS2_32_77"
    assert logged("is x64 but the view is x86; it is not used", "warn")
    assert any("is x64 but the view is x86; skipped" in e for e in task.outcome.sources.errors)


def test_renamed_dll_copy_asks_which_module_it_stands_for(registered, tmp_path, ui):
    dll = write(tmp_path, "net_copy.dll", [named(77, "FromTheCopy")], None)
    bv = make_view()
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_choice_input", 1)  # modules are sorted: mfc42, ws2_32
    task = plugin.resolve_with_dll_command(bv)
    prompt = [p for p in bn.PROMPTS if p[0] == "get_choice_input"][0][1]
    assert "net_copy.dll provides net_copy, which this view does not import by ordinal" in prompt[0]
    assert prompt[2] == ["mfc42", "ws2_32", "None: use it as it is"]
    assert task.dll_module == "ws2_32" and bv.get_symbol_at(IAT + 12).raw_name == "FromTheCopy"


def test_module_choice_can_be_cancelled_or_skipped(registered, tmp_path, ui):
    dll = write(tmp_path, "net_copy.dll", [named(77, "FromTheCopy")], None)
    bv = make_view()
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_choice_input", None)
    cancelled = plugin.resolve_with_dll_command(bv)
    assert cancelled.outcome is None and cancelled.dll_module == "" and adapter.is_busy(bv) is None
    assert bv.get_symbol_at(IAT + 12).raw_name == "Ordinal_WS2_32_77"
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_choice_input", 2)  # "None: use it as it is"
    task = plugin.resolve_with_dll_command(bv)
    assert task.dll_module == "" and bv.get_symbol_at(IAT + 12).raw_name == "Ordinal_WS2_32_77"
    assert "which this view does not import by ordinal; none of its names apply" in task.report


def test_unmatched_dll_headless_is_logged(registered, tmp_path):
    dll = write(tmp_path, "net_copy.dll", [named(77, "FromTheCopy")], None)
    bn.queue_response("get_open_filename_input", dll)
    plugin.resolve_with_dll_command(make_view())
    assert logged("provides net_copy, which this view does not import by ordinal", "warn")


def test_commands_leave_the_file_work_to_their_task(registered, tmp_path, monkeypatch):
    # PluginCommand actions run on the UI thread: they only ask for the file; the task reads it.
    calls = []
    for name in ("probe_source", "placeholder_modules", "dll_pdb_status", "export_map"):
        def spy(*args, _name=name, _original=getattr(adapter, name), **kwargs):
            calls.append(_name)
            return _original(*args, **kwargs)

        monkeypatch.setattr(adapter, name, spy)
    monkeypatch.setattr(bn.BackgroundTaskThread, "start", lambda self: None)  # started, not yet run
    bv = make_view()
    dll = write(tmp_path, "ws2_32.dll", [named(77, "WSAFromTheDll")], "WS2_32.dll")
    bn.queue_response("get_open_filename_input", dll)
    task = plugin.resolve_with_dll_command(bv)
    assert calls == [] and task.outcome is None and adapter.is_busy(bv) == "resolving"
    task.run()
    assert calls == ["probe_source", "placeholder_modules"] and adapter.is_busy(bv) is None
    assert bv.get_symbol_at(IAT + 12).raw_name == "WSAFromTheDll"
    calls.clear()
    bn.queue_response("get_open_filename_input", dll)
    export = plugin.export_map_command(bv)
    assert calls == [] and export.summary is None
    out = tmp_path / "out.json.gz"
    bn.queue_response("get_save_filename_input", str(out))
    export.run()
    assert calls == ["dll_pdb_status", "export_map"] and export.summary.entries == 1 and out.is_file()


def test_export_failures_inside_the_task_are_shown_in_the_ui(registered, tmp_path, ui, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "dll_pdb_status", explode)
    bn.queue_response("get_open_filename_input", str(tmp_path / "any.dll"))
    task = plugin.export_map_command(make_view())
    assert task.finished and task.summary is None
    ((_title, message, _buttons, icon),) = bn.MESSAGES
    assert message.startswith("Exporting an ordinal map failed: RuntimeError: boom")
    assert icon == bn.MessageBoxIcon.ErrorIcon and logged("exporting an ordinal map failed", "error")


def test_resolve_with_an_import_library(registered, tmp_path):
    lib = tmp_path / "ws2_32.lib"
    lib.write_bytes(archive(member(b"w/", short_import(0x14C, "_FromLib@0", "WS2_32.dll", 77, 0))))
    bv = make_view()
    bn.queue_response("get_open_filename_input", str(lib))
    task = plugin.resolve_with_dll_command(bv)
    assert bv.get_symbol_at(IAT + 12).raw_name == "FromLib"
    assert "chosen import library; ws2_32" in task.outcome.sources.descriptions[0]


# ------------------------------------------------------------------ reverting


def test_revert_command(configured):
    bv = make_view()
    plugin.resolve_command(bv)
    task = configured[REVERT]["action"](bv)
    assert task.result.restored == 6 and bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"
    assert logged("restored 6 placeholder name(s)") and adapter.is_busy(bv) is None
    (view, title, markdown, plain) = bn.REPORTS[-1]
    assert view is bv and title == "Ordinal Resolver: revert" and "Restored 6 placeholder name(s)." in markdown
    assert task.report == markdown and "Restored 6" in plain


def test_revert_asks_first_in_the_ui(configured, ui):
    bv = make_view()
    plugin.resolve_command(bv)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.revert_command(bv) is None and bv.get_symbol_at(IAT).raw_name == "socket"
    assert messages("Restore 6 placeholder name(s), put back the data-variable types the renames replaced, and "
                    "remove the comments and tags Ordinal Resolver added?")
    assert plugin.revert_command(bv).result.restored == 6


def test_nothing_to_revert(registered, ui):
    assert plugin.revert_command(make_view()) is None
    assert messages("Nothing to revert: Ordinal Resolver has not renamed anything in this view.")
    assert logged("Nothing to revert")


def test_revert_removes_leftover_tags_only(registered, ui):
    bv = make_view(imports=(("WS2_32.dll", 77),))
    plugin.resolve_command(bv)
    assert bv.get_tags_at(IAT)
    task = plugin.revert_command(bv)
    assert messages("Remove the 1 'Unresolved Ordinal Import' tag(s) Ordinal Resolver added?")
    assert task.result.tags_removed == 1 and not bv.get_tags_at(IAT)


def test_revert_command_logs_problems(configured, monkeypatch):
    bv = make_view()
    plugin.resolve_command(bv)

    def locked(sym):
        raise RuntimeError("locked")

    monkeypatch.setattr(bv, "undefine_user_symbol", locked)
    plugin.revert_command(bv)
    assert logged("locked", "warn")


def test_revert_command_mentions_vanished_and_changed_symbols(configured):
    bv = make_view(imports=(("WS2_32.dll", 23),))
    plugin.resolve_command(bv)
    bv.undefine_user_symbol(bv.get_symbol_at(EXTERN))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, IAT, "my_socket", namespace="WS2_32",
                                    ordinal=23))
    task = plugin.revert_command(bv)
    assert logged("restored 0 placeholder name(s); 1 left alone because they were renamed again since; "
                  "1 renamed symbol(s) no longer present (undone?)")
    assert "## Left alone (changed after the rename)" in task.report and "## No longer present" in task.report


def test_revert_failures_are_logged(configured, monkeypatch):
    bv = make_view()
    plugin.resolve_command(bv)

    def explode(view):
        raise RuntimeError("revert exploded")

    monkeypatch.setattr(adapter, "revert", explode)
    task = plugin.revert_command(bv)
    assert task.result is None and logged("revert exploded", "error") and adapter.is_busy(bv) is None


# ------------------------------------------------------------------ exporting maps


def test_export_map_command(registered, tmp_path):
    command = registered[EXPORT]["action"]
    bv = make_view()
    assert command(bv) is None  # no DLL chosen
    dll = write(tmp_path, "Custom.dll", [named(3, "Three")], "Custom.dll")
    bn.queue_response("get_open_filename_input", dll)
    unsaved = command(bv)
    assert unsaved.finished and unsaved.summary is None  # no output chosen
    assert bn.PROMPTS[-1] == ("get_save_filename_input", ("Save ordinal map", plugin.MAP_FILTER, "Custom.json.gz"))
    out = tmp_path / "out.json.gz"
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_save_filename_input", str(out))
    summary = command(bv).summary
    assert (summary.entries, summary.modules, summary.arches) == (1, ("custom",), ("x86",))
    assert load_map_file(out).tables[0].as_dict() == {3: "Three"}
    assert logged(f"Wrote 1 name(s) for custom (x86) to {out}. The map applies only to views of that architecture.")
    assert bn.MESSAGES == []  # headless: no dialogs


def test_export_offers_to_add_the_map(registered, tmp_path, ui):
    dll = write(tmp_path, "Custom.dll", [named(3, "Three")], "Custom.dll")
    out = str(tmp_path / "out.json.gz")
    for answer in (bn.MessageBoxButtonResult.NoButton, bn.MessageBoxButtonResult.YesButton,
                   bn.MessageBoxButtonResult.YesButton):
        bn.queue_response("get_open_filename_input", dll)
        bn.queue_response("get_save_filename_input", out)
        bn.queue_response("show_message_box", answer)
        plugin.export_map_command(make_view())
    assert messages("Add it to 'Extra ordinal maps' so that Resolve uses it?")
    assert bn.Settings().get_string_list("ordinal_resolver.mapPaths") == [out]  # added once
    assert logged(f"added {out} to ordinal_resolver.mapPaths")


def test_export_warns_about_empty_maps(registered, tmp_path, ui):
    dll = write(tmp_path, "Noname.dll", [Export(1), Export(2)], "Noname.dll")
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_save_filename_input", str(tmp_path / "out.json"))
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    summary = plugin.export_map_command(make_view()).summary
    assert summary.entries == 0 and summary.unnamed == 2
    (box,) = messages("Warning: the map is empty")
    assert box[3] == bn.MessageBoxIcon.WarningIcon and "2 ordinal-only export(s) have no name (export again" in box[1]


def test_export_shows_what_could_not_be_read(registered, tmp_path, ui):
    built = build_pe([named(1, "Alpha"), named(2, "Beta")], dll_name="Damaged.dll")
    dll = tmp_path / "Damaged.dll"
    dll.write_bytes(built.patched("name_pointers", "<I", 0x7FFF0000))  # name #0 cannot be read
    bn.queue_response("get_open_filename_input", str(dll))
    bn.queue_response("get_save_filename_input", str(tmp_path / "out.json"))
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    summary = plugin.export_map_command(make_view()).summary
    assert summary.entries == 1 and len(summary.warnings) == 1
    (box,) = messages("Warning: 1 problem(s) while reading")
    assert box[3] == bn.MessageBoxIcon.WarningIcon and summary.warnings[0] in box[1]
    assert logged(summary.warnings[0], "warn")


def dll_with_pdb(tmp_path, pdb_name="vendor.pdb"):
    built = build_pe([named(1, "Named"), Export(2, rva=TEXT_RVA + 0x10), Export(3, rva=TEXT_RVA + 0x20)],
                     dll_name="vendor.dll", codeview=(GUID.bytes_le, 1, "vendor.pdb"))
    dll = tmp_path / "vendor.dll"
    dll.write_bytes(built.data)
    pdb = build_pdb([public("_Two@0", 1, 0x10), public("_ThreeA", 1, 0x20), public("_ThreeB", 1, 0x20)],
                    sections=(TEXT_RVA, built.rvas["edata"]))
    return str(dll), pdb


def test_export_uses_a_matching_pdb_next_to_the_dll(registered, tmp_path):
    dll, pdb = dll_with_pdb(tmp_path)
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("get_save_filename_input", str(tmp_path / "vendor.json.gz"))
    summary = plugin.export_map_command(make_view()).summary
    assert summary.pdb.endswith("vendor.pdb") and summary.entries == 2 and summary.candidates == 1
    table = load_map_file(tmp_path / "vendor.json.gz").tables[0]
    assert table.as_dict() == {1: "Named", 2: "Two"} and table.candidates == ((3, ("ThreeA", "ThreeB")),)
    assert logged("using") and logged("1 folded-code ordinal(s) are listed with their candidate names")
    assert logged("Ordinal-only exports were named with vendor.pdb.")


def test_export_asks_for_the_pdb(registered, tmp_path, ui):
    dll, pdb = dll_with_pdb(tmp_path)
    elsewhere = tmp_path / "symbols"
    elsewhere.mkdir()
    (elsewhere / "vendor.pdb").write_bytes(pdb)
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)  # choose the PDB?
    bn.queue_response("get_open_filename_input", str(elsewhere / "vendor.pdb"))
    bn.queue_response("get_save_filename_input", str(tmp_path / "vendor.json.gz"))
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)  # add to the maps?
    summary = plugin.export_map_command(make_view()).summary
    assert messages("vendor.dll has 2 ordinal-only export(s) that its export table cannot name")
    assert summary.pdb == str(elsewhere / "vendor.pdb") and summary.entries == 2
    assert [p for p in bn.PROMPTS if p[0] == "get_open_filename_input"][1][1] == (
        "PDB of vendor.dll (vendor.pdb)", plugin.PDB_FILTER)


def test_export_without_the_pdb(registered, tmp_path, ui):
    dll, _pdb = dll_with_pdb(tmp_path)
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    bn.queue_response("get_open_filename_input", None)  # cancelled the PDB dialog
    bn.queue_response("get_save_filename_input", str(tmp_path / "vendor.json.gz"))
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    summary = plugin.export_map_command(make_view()).summary
    assert summary.pdb == "" and summary.entries == 1 and summary.unnamed == 2


def test_the_export_can_be_cancelled_while_the_pdb_is_read(registered, tmp_path, ui, monkeypatch):
    dll, pdb = dll_with_pdb(tmp_path)
    (tmp_path / "vendor.pdb").write_bytes(pdb)
    monkeypatch.setattr(bn.BackgroundTaskThread, "start", lambda self: None)  # started, not yet run
    bn.queue_response("get_open_filename_input", dll)
    task = plugin.export_map_command(make_view())
    assert task.can_cancel
    task.cancel()
    bn.queue_response("get_save_filename_input", str(tmp_path / "vendor.json.gz"))
    task.run()
    assert task.summary is None and not (tmp_path / "vendor.json.gz").exists()
    assert logged("was cancelled; nothing was written", "info") and not bn.MESSAGES


def test_export_with_a_wrong_pdb_reports_the_mismatch(registered, tmp_path, ui):
    dll, _pdb = dll_with_pdb(tmp_path)
    wrong = tmp_path / "wrong.pdb"
    wrong.write_bytes(build_pdb([public("x", 1, 0)], age=7))
    bn.queue_response("get_open_filename_input", dll)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    bn.queue_response("get_open_filename_input", str(wrong))
    bn.queue_response("get_save_filename_input", str(tmp_path / "vendor.json.gz"))
    assert plugin.export_map_command(make_view()).summary is None
    assert messages("wrong.pdb does not belong to vendor.dll") and not (tmp_path / "vendor.json.gz").exists()


def test_export_an_import_library(registered, tmp_path):
    lib = tmp_path / "multi.lib"
    lib.write_bytes(archive(member(b"a/", short_import(0x14C, "_A@0", "A.dll", 1, 0)),
                            member(b"b/", short_import(0x8664, "B", "B.dll", 2, 0))))
    bn.queue_response("get_open_filename_input", str(lib))
    bn.queue_response("get_save_filename_input", str(tmp_path / "multi.json"))
    summary = plugin.export_map_command(make_view()).summary
    assert summary.modules == ("a", "b") and summary.arches == ("x86", "x64") and summary.entries == 2
    assert logged("Wrote 2 name(s) for a/b (x86/x64)")


def test_export_map_command_reports_errors(registered, tmp_path):
    bad = tmp_path / "bad.dll"
    bad.write_bytes(b"not a PE")
    bn.queue_response("get_open_filename_input", str(bad))
    bn.queue_response("get_save_filename_input", str(tmp_path / "out.json"))
    assert plugin.export_map_command(make_view()).summary is None
    assert bn.MESSAGES and "Could not export" in bn.MESSAGES[0][1] and bn.MESSAGES[0][3] == bn.MessageBoxIcon.ErrorIcon
    assert not os.path.exists(tmp_path / "out.json")


# ------------------------------------------------------------------ automatic resolving


def test_automatic_resolving(configured):
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bv = make_view()
    callback(bv)
    assert bv.get_symbol_at(IAT).raw_name == "Ordinal_WS2_32_23"  # off by default
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)
    callback(bn.BinaryView(b"", view_type="ELF"))
    callback(bv)
    assert bv.get_symbol_at(IAT).raw_name == "socket" and bn.REPORTS


def test_automatic_resolving_skips_reports_when_nothing_was_found(registered):
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)
    callback(make_view(imports=()))
    assert bn.REPORTS == []


def test_reopening_a_database_does_not_bring_the_report_back(registered):
    # autoResolve on a view whose ordinal imports all stay unresolved: the first run tags them and reports;
    # running again on the next open changes nothing, so it neither writes to the database nor reports.
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)
    bv = make_view(imports=(("WS2_32.dll", 77),))
    callback(bv)
    assert len(bn.REPORTS) == 1 and bv.undo_groups == 1
    mutations = len(bv.mutations)
    callback(bv)
    assert len(bn.REPORTS) == 1 and bv.undo_groups == 1 and len(bv.mutations) == mutations
    assert logged("automatic resolve: nothing new to rename, so no report is shown")
    plugin.resolve_command(bv)  # asked for explicitly: the report comes
    assert len(bn.REPORTS) == 2


def test_automatic_resolving_reports_failures_to_apply(configured, monkeypatch):
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)
    bv = make_view(imports=(("WS2_32.dll", 23),))

    def refuse(sym):
        raise RuntimeError("read-only")

    monkeypatch.setattr(bv, "define_user_symbol", refuse)
    bn.Settings().set_bool("ordinal_resolver.addTags", False)
    callback(bv)
    assert len(bn.REPORTS) == 1 and "failed: read-only" in bn.REPORTS[0][2]


def test_automatic_resolving_respects_show_report(configured):
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)
    bn.Settings().set_bool("ordinal_resolver.showReport", False)
    bv = make_view()
    callback(bv)
    assert bv.get_symbol_at(IAT).raw_name == "socket" and bn.REPORTS == []


def test_automatic_resolving_never_raises(registered, monkeypatch):
    (callback,) = bn.BinaryViewType.initial_analysis_callbacks
    bn.Settings().set_bool("ordinal_resolver.autoResolve", True)

    def explode(bv):
        raise RuntimeError("options exploded")

    monkeypatch.setattr(plugin, "read_options", explode)
    callback(make_view())
    assert logged("automatic resolve failed", "error")


def test_automatic_resolving_registration_failures_are_logged(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)

    def refuse(callback):
        raise RuntimeError("no events")

    monkeypatch.setattr(bn.BinaryViewType, "add_binaryview_initial_analysis_completion_event", staticmethod(refuse))
    plugin.register()
    assert logged("automatic resolving unavailable: no events", "warn")


def test_guard_logs_and_swallows_exceptions():
    def failing(bv):
        raise ValueError("nope")

    wrapped = plugin._guard(failing)
    assert wrapped(None) is None and wrapped.__name__ == "failing"
    assert logged("failing failed", "error") and bn.MESSAGES == []


def test_guard_shows_command_failures_in_the_ui(ui):
    def resolve_command(bv):
        raise ValueError("nope")

    assert plugin._guard(resolve_command)(None) is None
    ((_title, message, _buttons, icon),) = bn.MESSAGES
    assert message.startswith("Resolve command failed: ValueError: nope") and icon == bn.MessageBoxIcon.ErrorIcon
    assert logged("resolve_command failed", "error")


def test_ui_detection_survives_errors(monkeypatch):
    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert plugin._ui() is False
