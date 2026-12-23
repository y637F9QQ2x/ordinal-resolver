"""Which map files of a large directory are read, and the cache of parsed map sources."""

import os

import binaryninja as bn
import pytest

from ordinal_resolver import bn_adapter as adapter
from ordinal_resolver.core.errors import ParseError
from ordinal_resolver.core.ordinal_map import Conflict, MapDocument, MapTable
from ordinal_resolver.map_files import save_map_file
from pdb_synth import archive, member, short_import
from fake_views import make_view


def touch_all(directory, names):
    for name in names:
        (directory / name).write_bytes(b"{}")


def listed(paths, warnings=None, wanted=None):
    return [os.path.basename(p) for p in adapter.iter_map_files(paths, warnings, wanted)]


def save(path, module, ordinals, candidates=None):
    save_map_file(path, MapDocument.create([MapTable.create(module, "any", ordinals, candidates=candidates)]))
    return str(path)


# ------------------------------------------------------------------ choosing the files of a large directory


def test_source_module_names():
    assert adapter._source_module("WS2_32.Lib") == "ws2_32"
    assert adapter._source_module("ws2_32.json.gz") == "ws2_32"
    assert adapter._source_module("MFC42U.DEF") == "mfc42u"
    assert adapter._source_module("kernel32.dll.json") == "kernel32"
    assert adapter._source_module(".lib") == ""
    assert adapter._source_module("notes.txt") == ""


def test_files_named_after_wanted_modules_survive_the_cap(tmp_path, monkeypatch):
    touch_all(tmp_path, ["Beta.json", "Zeta.json", "alpha.json", "kernel32.lib", "ws2_32.JSON"])
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 3)
    warnings = []
    # Selected: the two wanted files, then "alpha.json" (case-insensitive order); yielded in sorted() order.
    assert listed([str(tmp_path)], warnings, {"ws2_32", "kernel32"}) == ["alpha.json", "kernel32.lib", "ws2_32.JSON"]
    assert warnings == [f"{tmp_path}: 5 map files, only 3 are read: the 2 named after modules this view imports, "
                        f"then the first 1 of the rest (alphabetically)"]


def test_without_wanted_files_the_fill_is_case_insensitive(tmp_path, monkeypatch):
    touch_all(tmp_path, ["Beta.json", "Zeta.json", "alpha.json"])
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 2)
    warnings = []
    assert listed([str(tmp_path)], warnings, {"ws2_32"}) == ["Beta.json", "alpha.json"]
    assert warnings == [f"{tmp_path}: 3 map files, only the first 2 (alphabetically) are read"]
    # No ``wanted`` at all: exactly the earlier behaviour (the first files in sorted() order).
    assert listed([str(tmp_path)], None, None) == ["Beta.json", "Zeta.json"]
    assert listed([str(tmp_path)], None, set()) == ["Beta.json", "Zeta.json"]


def test_more_wanted_files_than_the_cap(tmp_path, monkeypatch):
    touch_all(tmp_path, ["b.json", "WS2_32.lib", "ws2_32.def", "a.json"])
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 1)
    warnings = []
    assert listed([str(tmp_path)], warnings, {"ws2_32"}) == ["ws2_32.def"]
    assert warnings == [f"{tmp_path}: 4 map files, only 1 are read: the 1 named after modules this view imports, "
                        f"then the first 0 of the rest (alphabetically)"]


def test_directories_under_the_cap_are_read_as_before(tmp_path):
    touch_all(tmp_path, ["b.json", "A.json", "ws2_32.lib"])
    warnings = []
    assert listed([str(tmp_path)], warnings, {"ws2_32"}) == ["A.json", "b.json", "ws2_32.lib"]
    assert warnings == []


def test_load_maps_reads_the_import_library_of_an_imported_module_first(tmp_path, monkeypatch):
    maps = tmp_path / "maps"
    maps.mkdir()
    save(maps / "a.json", "ws2_32", {1: "FromA"})
    save(maps / "b.json", "ws2_32", {2: "FromB"})
    (maps / "WS2_32.Lib").write_bytes(archive(member(b"w/", short_import(0x14C, "FromLib", "WS2_32.dll", 3, 0))))
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 2)
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(str(maps),)))
    assert sources.maps.lookup("ws2_32", 3) == "FromLib"
    assert sources.maps.lookup("ws2_32", 1) == "FromA" and sources.maps.lookup("ws2_32", 2) is None
    assert any("only 2 are read: the 1 named after modules this view imports" in e for e in sources.errors)


def test_precedence_inside_a_directory_stays_in_sorted_order(tmp_path, monkeypatch):
    maps = tmp_path / "maps"
    maps.mkdir()
    save(maps / "A.json", "ws2_32", {1: "FromUpperA"})
    save(maps / "ws2_32.json", "ws2_32", {1: "FromWs"})
    save(maps / "z.json", "ws2_32", {9: "FromZ"})
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 2)
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(str(maps),)))
    assert sources.maps.lookup("ws2_32", 1) == "FromUpperA"  # "A.json" sorts before "ws2_32.json"
    assert sources.maps.lookup("ws2_32", 9) is None
    assert [(c.kept, c.other) for c in sources.conflicts] == [("FromUpperA", "FromWs")]


# ------------------------------------------------------------------ candidate conflicts through load_maps


def test_differing_candidate_lists_of_two_map_files_are_reported(tmp_path):
    first = save(tmp_path / "first.json", "mfc42", {}, {5: ["A", "B"]})
    second = save(tmp_path / "second.json", "mfc42", {}, {5: ["A", "C"]})
    bv = make_view(imports=(("MFC42.DLL", 5),))
    sources = adapter.load_maps(bv, ["mfc42"], adapter.Options(map_paths=(first, second)))
    assert sources.conflicts == [Conflict("mfc42", 5, "A | B", first, "A | C", second)]
    assert sources.maps.candidates("mfc42", 5) == ("A", "B")


# ------------------------------------------------------------------ the cache of parsed map sources


class CountingLoader:
    def __init__(self, real, warning=None):
        self.real = real
        self.calls = []
        self.warning = warning

    def __call__(self, path, warnings=None):
        self.calls.append(path)
        if self.warning is not None and warnings is not None:
            warnings.append(self.warning)
        return self.real(path, warnings)


@pytest.fixture
def counting(monkeypatch):
    loader = CountingLoader(adapter.load_map_source)
    monkeypatch.setattr(adapter, "load_map_source", loader)
    return loader


def test_a_map_source_is_parsed_once_while_it_is_unchanged(tmp_path, counting):
    path = save(tmp_path / "ws2_32.json", "ws2_32", {1: "First"})
    options = adapter.Options(map_paths=(path,))
    for _ in range(3):
        assert adapter.load_maps(make_view(), ["ws2_32"], options).maps.lookup("ws2_32", 1) == "First"
    assert counting.calls == [path]


def test_a_changed_map_source_is_read_again(tmp_path, counting):
    path = save(tmp_path / "ws2_32.json", "ws2_32", {1: "First"})
    options = adapter.Options(map_paths=(path,))
    adapter.load_maps(make_view(), ["ws2_32"], options)
    save(tmp_path / "ws2_32.json", "ws2_32", {1: "SecondLonger"})  # another size, so another key
    assert adapter.load_maps(make_view(), ["ws2_32"], options).maps.lookup("ws2_32", 1) == "SecondLonger"
    assert counting.calls == [path, path]


def test_cached_sources_repeat_their_warnings(tmp_path, monkeypatch):
    loader = CountingLoader(adapter.load_map_source, warning="damaged member skipped")
    monkeypatch.setattr(adapter, "load_map_source", loader)
    path = save(tmp_path / "ws2_32.json", "ws2_32", {1: "First"})
    for _ in range(2):
        warnings = []
        adapter._cached_map_source(path, warnings)
        assert warnings == ["damaged member skipped"]
    assert len(loader.calls) == 1
    bn.LOG.clear()
    sources = adapter.load_maps(make_view(), ["ws2_32"], adapter.Options(map_paths=(path,)))
    assert "damaged member skipped" in sources.errors and len(loader.calls) == 1
    assert any(level == "warn" and text == "damaged member skipped" for level, text, _g in bn.LOG)


def test_failed_reads_are_not_cached(tmp_path, counting):
    junk = tmp_path / "junk.json"
    junk.write_bytes(b"not json")
    missing = str(tmp_path / "missing.json")
    for _ in range(2):
        with pytest.raises(ParseError):
            adapter._cached_map_source(str(junk), [])
        with pytest.raises(OSError):
            adapter._cached_map_source(missing, [])
    assert counting.calls == [str(junk), missing, str(junk), missing]


def test_files_that_cannot_be_stat_ed_are_not_cached(tmp_path, counting, monkeypatch):
    path = save(tmp_path / "ws2_32.json", "ws2_32", {1: "First"})
    monkeypatch.setattr(adapter, "_source_cache_key", lambda path: None)
    adapter._cached_map_source(path, [])
    adapter._cached_map_source(path, [])
    assert counting.calls == [path, path]


def test_the_cache_key_names_the_file_and_its_state(tmp_path):
    path = save(tmp_path / "ws2_32.json", "ws2_32", {1: "First"})
    info = os.stat(path)
    assert adapter._source_cache_key(path) == (os.path.normcase(os.path.abspath(path)), info.st_size,
                                               info.st_mtime_ns, info.st_ino)
    assert adapter._source_cache_key(str(tmp_path / "missing.json")) is None


def test_the_cache_is_bounded_by_sources(tmp_path, counting, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_CACHED_SOURCES", 1)
    one = save(tmp_path / "one.json", "one", {1: "a"})
    two = save(tmp_path / "two.json", "two", {1: "b"})
    for path in (one, two, one, one):
        adapter._cached_map_source(path, [])
    assert counting.calls == [one, two, one]
    assert len(adapter._SOURCE_CACHE) == 1


def test_the_cache_is_bounded_by_entries(tmp_path, counting, monkeypatch):
    big = save(tmp_path / "big.json", "big", {n: f"f{n}" for n in range(1, 11)})  # 10 entries + 1
    small = save(tmp_path / "small.json", "small", {1: "a"})  # 1 entry + 1
    monkeypatch.setattr(adapter, "MAX_CACHED_SOURCE_ENTRIES", 10)
    adapter._cached_map_source(big, [])  # too large to keep
    adapter._cached_map_source(big, [])
    assert counting.calls == [big, big] and adapter._SOURCE_CACHE_SIZE["entries"] == 0
    monkeypatch.setattr(adapter, "MAX_CACHED_SOURCE_ENTRIES", 12)
    adapter._cached_map_source(big, [])  # 11 kept
    adapter._cached_map_source(small, [])  # 13 > 12: the oldest (big) goes
    assert list(key[0] for key in adapter._SOURCE_CACHE) == [os.path.normcase(os.path.abspath(small))]
    assert adapter._SOURCE_CACHE_SIZE["entries"] == 2
    adapter.clear_source_cache()
    assert not adapter._SOURCE_CACHE and adapter._SOURCE_CACHE_SIZE["entries"] == 0


def test_a_source_parsed_twice_at_once_is_counted_once(tmp_path, monkeypatch):
    # Two runs may parse the same unchanged file at the same time; the second result replaces the first.
    path = save(tmp_path / "one.json", "one", {1: "a"})
    real = adapter.load_map_source

    def racing(path, warnings=None):
        document = real(path, warnings)
        with adapter._SOURCE_CACHE_LOCK:
            adapter._SOURCE_CACHE[adapter._source_cache_key(path)] = (document, (), 2)
            adapter._SOURCE_CACHE_SIZE["entries"] += 2
        return document

    monkeypatch.setattr(adapter, "load_map_source", racing)
    adapter._cached_map_source(path, [])
    assert len(adapter._SOURCE_CACHE) == 1 and adapter._SOURCE_CACHE_SIZE["entries"] == 2


# ------------------------------------------------------------------ regressions


def test_verify_only_module_files_survive_the_cap(tmp_path, monkeypatch):
    # ws2_32 is only checked (verify_modules), not named; its import library sorts last case-insensitively.
    maps = tmp_path / "maps"
    maps.mkdir()
    save(maps / "a.json", "other", {1: "FromA"})
    save(maps / "b.json", "other", {2: "FromB"})
    (maps / "WS2_32.Lib").write_bytes(archive(member(b"w/", short_import(0x14C, "FromLib", "WS2_32.dll", 3, 0))))
    monkeypatch.setattr(adapter, "MAX_MAP_FILES", 2)
    sources = adapter.load_maps(make_view(), ["kernel32"], adapter.Options(map_paths=(str(maps),)),
                                verify_modules=["ws2_32"])
    assert sources.verify is not None and sources.verify.lookup("ws2_32", 3) == "FromLib"
    assert any("only 2 are read: the 1 named after modules this view imports" in e for e in sources.errors)
    # Verify-only modules choose which files are read; they do not become modules to name.
    assert sources.maps.lookup("ws2_32", 3) is None


def test_export_map_forgets_the_cached_parse_of_the_file_it_rewrites(tmp_path, counting):
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "widgets.def").write_bytes(b"EXPORTS\n WidgetOne @1\n")
    (second / "widgets.def").write_bytes(b"EXPORTS\n WidgetTwo @1\n")
    out = str(tmp_path / "widgets.json")
    adapter.export_map(str(first / "widgets.def"), out)
    assert adapter._cached_map_source(out, []).ordinal_map("any", {"widgets"}).lookup("widgets", 1) == "WidgetOne"
    before = os.stat(out)
    adapter.export_map(str(second / "widgets.def"), out)  # same size, rewritten in place
    os.utime(out, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert adapter._source_cache_key(out) == (os.path.normcase(os.path.abspath(out)), before.st_size,
                                              before.st_mtime_ns, before.st_ino)
    assert adapter._cached_map_source(out, []).ordinal_map("any", {"widgets"}).lookup("widgets", 1) == "WidgetTwo"
    assert [path for path in counting.calls if path == out] == [out, out]
    assert adapter._SOURCE_CACHE_SIZE["entries"] == sum(entry[2] for entry in adapter._SOURCE_CACHE.values())


def test_a_failed_export_still_forgets_the_cached_parse(tmp_path, monkeypatch):
    out = save(tmp_path / "widgets.json", "widgets", {1: "Old"})
    adapter._cached_map_source(out, [])
    other = save(tmp_path / "other.json", "other", {1: "Kept"})
    adapter._cached_map_source(other, [])
    deffile = tmp_path / "widgets.def"
    deffile.write_bytes(b"EXPORTS\n WidgetOne @1\n")

    def failing(path, document):
        raise OSError("disk full")

    monkeypatch.setattr(adapter, "save_map_file", failing)
    with pytest.raises(OSError):
        adapter.export_map(str(deffile), out)
    assert [key[0] for key in adapter._SOURCE_CACHE] == [os.path.normcase(os.path.abspath(other))]
    assert adapter._SOURCE_CACHE_SIZE["entries"] == 2
