"""Private Salt cache for direct module calls outside the Salt loader."""

from importlib import import_module
from pkgutil import iter_modules

import pytest


@pytest.fixture
def private_minion(tmp_path_factory, monkeypatch):
    cachedir = str(tmp_path_factory.mktemp("minion-cache"))
    for group in ("modules", "states"):
        pkg = import_module("saltext.onec." + group)
        for entry in iter_modules(pkg.__path__, pkg.__name__ + "."):
            mod = import_module(entry.name)
            if hasattr(mod, "__opts__"):
                monkeypatch.setattr(mod, "__opts__", {"cachedir": cachedir})
    return cachedir
