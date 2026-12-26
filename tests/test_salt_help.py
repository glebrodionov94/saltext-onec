"""Check discoverable Salt help and examples without executing them."""

import inspect
import re
import shlex
from importlib import import_module
from pathlib import Path

import pytest
import yaml

API = Path(__file__).resolve().parents[1] / "docs" / "api.md"


@pytest.mark.parametrize(
    "key",
    [
        line.split("(", 1)[0]
        for line in API.read_text(encoding="utf-8").splitlines()
        if line.startswith(("modules.", "states."))
    ],
)
def test_salt_help(key):
    group, mod, name = key.split(".")
    plugin = import_module(f"saltext.onec.{group}.{mod}")
    func = getattr(plugin, "list_" if name == "list" else name)
    doc = inspect.getdoc(func) or ""
    target = f"{mod}.{name}"
    if group == "modules":
        assert "CLI Example:" in doc
        calls = [
            s.strip()
            for s in doc.splitlines()
            if s.strip().startswith("salt-call --local ")
        ]
        assert calls
        for command in calls:
            prefix, local, method, *params = shlex.split(command)
            assert (prefix, local, method) == ("salt-call", "--local", target)
            kwargs = dict(arg.split("=", 1) for arg in params)
            assert len(params) == len(kwargs)
            inspect.signature(func).bind(**kwargs)
            if "test" in inspect.signature(func).parameters:
                assert kwargs.get("test") == "True"
    else:
        code = re.search(
            r"(?ms)^\.\. code-block:: yaml\s*?\n\n((?:[ \t]+[^\n]*\n?)+)", doc
        )
        assert code
        example = yaml.safe_load(code.group(1))
        assert len(example) == 1
        ident, spec = next(iter(example.items()))
        assert list(spec) == [target]
        args = spec[target] or []
        kwargs = {k: v for arg in args for k, v in arg.items()}
        assert len(args) == len(kwargs)
        kwargs.setdefault("name", ident)
        inspect.signature(func).bind(**kwargs)
