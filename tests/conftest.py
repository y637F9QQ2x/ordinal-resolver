import os
import sys

# Make the fake Binary Ninja API, the repository root (for the plugin package) and this directory
# (for the synthetic-PE helper) importable BEFORE any test module is imported.  Any real Binary Ninja
# already imported is dropped, and the fake goes first on sys.path so it shadows a real install.
_TESTS = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TESTS)
_FAKE = os.path.join(_TESTS, "fake_binaryninja")
for _name in [m for m in sys.modules if m == "binaryninja" or m.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (_TESTS, _ROOT, _FAKE):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (the fake; asserted below)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == _FAKE, \
    "tests must run against tests/fake_binaryninja, not a real Binary Ninja installation"


@pytest.fixture(scope="session", autouse=True)
def _sample_map(tmp_path_factory):
    """Write the synthetic sample map (tests/sample_maps.py) once per session."""
    import sample_maps

    return sample_maps.write(tmp_path_factory.mktemp("sample-map"))


def _clear_map_source_caches():
    """Forget map sources parsed by an earlier test (the adapter keeps them between runs)."""
    for name, module in list(sys.modules.items()):
        clear = getattr(module, "clear_source_cache", None)
        if name.endswith("bn_adapter") and callable(clear):
            clear()


@pytest.fixture(autouse=True)
def _reset_fake_binaryninja():
    binaryninja._reset_all()
    _clear_map_source_caches()
    yield
    binaryninja._reset_all()
    _clear_map_source_caches()
