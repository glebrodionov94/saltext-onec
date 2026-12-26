"""Exercise every documented state against an isolated execution boundary."""

import inspect
from copy import deepcopy
from importlib import import_module
from pathlib import Path

import pytest
import yaml

from saltext.onec.utils.errors import SaltCommandError, SaltInputError
from saltext.onec.utils.writer import status

_API = Path(__file__).resolve().parents[1] / "docs" / "api.md"
_STATES = [
    line.partition("(")[0][7:]
    for line in _API.read_text(encoding="utf8").splitlines()
    if line.startswith("states.")
]
_METHODS = {
    "managed": "update",
    "present": "ensure",
    "absent": "remove",
    "acl_absent": "revoke",
    "acl_present": "ensure_hash",
    "enabled": "enable",
    "disabled": "disable",
}
_SPECIAL = {"onec_rule.managed": "reconcile", "onec_infobase.absent": "unregister"}


@pytest.mark.parametrize("public", _STATES)
@pytest.mark.parametrize("test", [True, False])
def test_state_boundary(public, test, tmp_path, monkeypatch):
    resource, verb = public.split(".")
    state = import_module("saltext.onec.states." + resource)
    execute = import_module("saltext.onec.modules." + resource)
    method = _SPECIAL.get(public, _METHODS[verb])
    signature = inspect.signature(getattr(execute, method))
    target = resource + "." + method
    fun = getattr(state, verb)
    ((name, doc),) = yaml.safe_load(
        inspect.getdoc(fun).split(".. code-block:: yaml")[-1]
    ).items()
    args = {"name": name}
    for param in doc[public]:
        args.update(param)
    args.pop("profile", None)
    args["connection"] = {"ras": "audit.invalid:1545"}
    if public == "onec_admin.present":
        args["auth_methods"] = ["pwd"]
    if public == "onec_infobase.present":
        args["verify_delays"] = [1, 2]
    original = deepcopy(args)
    opts = {"test": test, "cachedir": str(tmp_path)}
    monkeypatch.setattr(state, "__opts__", opts)
    calls = []

    def respond(**kwargs):
        signature.bind(**kwargs)
        assert kwargs["test"] is test
        assert status(opts)["busy"] is not test
        calls.append(target)
        for item in kwargs.values():
            if isinstance(item, (dict, list)):
                item.clear()
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(state, "__salt__", {target: respond})
    diff = {"field": {"old": 1, "new": 2}}
    scenarios = [
        (diff, None if test else True, diff),
        ({}, True, {}),
        ({"result": False}, False, {}),
        (SaltCommandError("PRIVATE"), False, {}),
        (SaltInputError("PRIVATE"), False, {}),
    ]
    for answer, expected, changes in scenarios:
        calls.clear()
        ret = fun(**args)
        assert calls == [target]
        assert ret["name"] == args["name"] and ret["result"] is expected
        assert ret["changes"] == changes and isinstance(ret["comment"], str)
        assert "PRIVATE" not in str(ret) and args == original
        assert not status(opts)["busy"]
