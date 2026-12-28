"""Pinned behavior from isolated 8.5 RAC, not general command passthrough."""

from importlib import import_module
from unittest.mock import Mock

import pytest

from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
COUNTER = {
    "collection_time": 60,
    "group": "users",
    "filter_type": "all",
    "duration": True,
}
LIMIT = {"action": "none", "counter": "monitor", "duration": 120}
PRESENT = "name : monitor\ncollection-time : 60\ngroup : users\nfilter-type : all\nfilter : \nduration : analyze\ncpu-time : not-analyze\n"
BOUND = "name : observe\naction : none\ncounter : monitor\nduration : 120\n"
V = "data-version : 01"


OTHER_METRICS = "memory read write duration-dbms dbms-bytes service call number-of-active-sessions number-of-sessions".split()


def versioned(row):
    return row + "\n" + V


def api(name, monkeypatch, *responses):
    mod = import_module("saltext.onec.modules.onec_" + name)
    client = Mock()
    client.auth.return_value = []
    client.run.side_effect = responses
    monkeypatch.setattr(mod, "_Client", lambda *_: client)
    return mod, client.run


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"group": "admin"},
        {"collection_time": False},
        {"duration": 1},
        {"password": "hidden"},
        {"cpu_time": True, "cpu-time": True},
    ],
)
def test_invalid_counter(bad, monkeypatch):
    mod, run = api("counter", monkeypatch, V)
    with pytest.raises(InvocationError):
        mod.ensure("monitor", C, bad, test=False)
    assert all(c.args[0][1] == "list" for c in run.call_args_list)


def test_counter_timeout_one_write(monkeypatch):
    mod, run = api(
        "counter", monkeypatch, V, CommandError("timeout"), versioned(PRESENT)
    )
    result = mod.ensure("monitor", C, COUNTER, test=False)
    assert result["reconciled_after_error"] and run.call_count == 3
    cmd = run.call_args_list[1].args[0]
    assert cmd[:2] == ["counter", "update"] and "--data-version=01" in cmd
    assert "--duration=analyze" in cmd and "--collection-time=60" in cmd


@pytest.mark.parametrize(
    "mode,name,settings,row",
    [("counter", "monitor", COUNTER, PRESENT), ("limit", "observe", LIMIT, BOUND)],
)
def test_noop(mode, name, settings, row, monkeypatch):
    mod, run = api(mode, monkeypatch, versioned(row), versioned(PRESENT))
    assert mod.ensure(name, C, settings, test=False) == {}
    assert all(c.args[0][1] == "list" for c in run.call_args_list)


@pytest.mark.parametrize(
    "action", ["interrupt-session", "set-low-priority-thread", "interrupt-current-call"]
)
def test_no_interruption(action, monkeypatch):
    mod, run = api("limit", monkeypatch, V, versioned(PRESENT))
    with pytest.raises(InvocationError):
        mod.ensure("observe", C, {**LIMIT, "action": action}, test=False)
    assert all(c.args[0][1] == "list" for c in run.call_args_list)


def test_protect_bound_counter(monkeypatch):
    mod, run = api("counter", monkeypatch, versioned(PRESENT), versioned(BOUND))
    with pytest.raises(SettingsError, match="BOUND"):
        mod.remove("monitor", C, "monitor", test=False)
    assert run.call_count == 2


def test_missing_version(monkeypatch):
    mod, run = api("counter", monkeypatch, PRESENT)
    with pytest.raises(SettingsError):
        mod.ensure("monitor", C, COUNTER, test=False)
    assert run.call_count == 1


def test_unconfirmed(monkeypatch):
    mod, run = api("counter", monkeypatch, V, "", V)
    with pytest.raises(CommandError):
        mod.ensure("monitor", C, COUNTER, test=False)
    assert run.call_count == 3


def test_profile_no_privilege_grant(monkeypatch):
    mod, run = api("profile", monkeypatch, "name : restricted\npriv : no\n" + V)
    with pytest.raises(InvocationError):
        mod.update("restricted", C, {"priv": True}, test=False)
    assert all(c.args[0][1] == "list" for c in run.call_args_list)


def test_profile_versions_and_partial_change(monkeypatch):
    before = (
        "name : restricted\npriv : yes\nconfig : no\n"
        + V
        + "\n\nname : another\npriv : no\n"
        + V
    )
    mod, run = api(
        "profile", monkeypatch, before, "", before.replace("priv : yes", "priv : no")
    )
    assert mod.update("restricted", C, {"priv": False}, test=False)
    cmd = run.call_args_list[1].args[0]
    assert (
        "--priv=no" in cmd and "--data-version=01" in cmd and "--config=no" not in cmd
    )


def test_partial_update_preserves_counter_and_limit_fields(monkeypatch):
    counter = (
        PRESENT
        + "descr : Проверка\n"
        + "".join(f"{key} : not-analyze\n" for key in OTHER_METRICS)
    )
    expected = counter.replace("cpu-time : not-analyze", "cpu-time : analyze")
    mod, run = api(
        "counter", monkeypatch, versioned(counter), V, "", versioned(expected)
    )
    assert mod.update("monitor", C, {"cpu_time": True}, test=False)
    cmd = run.call_args_list[2].args[0]
    assert "--duration=analyze" in cmd and "--descr=Проверка" in cmd
    limit = (
        BOUND
        + "cpu-time : 14\nerror-message : Message\n"
        + "".join(f"{key} : 0\n" for key in OTHER_METRICS)
    )
    mod, run = api(
        "limit",
        monkeypatch,
        versioned(limit),
        versioned(expected),
        "",
        versioned(limit.replace("120", "121")),
    )
    assert mod.update("observe", C, {"duration": 121}, test=False)
    cmd = run.call_args_list[2].args[0]
    assert "--cpu-time=14" in cmd and "--error-message=Message" in cmd


def test_unsupported_field_refused_before_replacement(monkeypatch):
    mod, run = api(
        "counter", monkeypatch, versioned(PRESENT + "new-metric : analyze\n"), V
    )
    with pytest.raises(SettingsError, match="POLICY_SCHEMA"):
        mod.update("monitor", C, {"cpu_time": True}, test=False)
    assert all(c.args[0][1] == "list" for c in run.call_args_list)
