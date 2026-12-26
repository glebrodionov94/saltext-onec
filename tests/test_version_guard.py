"""Optimistic version guard on resource-specific managed updates."""

from importlib import import_module
from unittest.mock import Mock

import pytest

from saltext.onec.clients.rac import RacClient

pytestmark = pytest.mark.usefixtures("private_minion")
C = "c0000000-0000-4000-8000-000000000001"
OBJ = "e0000000-0000-4000-8000-000000000002"


@pytest.fixture(params=["cluster", "server", "infobase"])
def subject(request, monkeypatch):
    mode = request.param
    module = import_module("saltext.onec.modules.onec_" + mode)
    state = import_module("saltext.onec.states.onec_" + mode)
    monkeypatch.setattr(state, "__salt__", {"onec_" + mode + ".update": module.update})
    kwargs = {"cluster": C}
    summary = []
    if mode == "cluster":
        kwargs["settings"] = {"expiration_timeout": 12}
        key = "expiration-timeout"
        old = "10"
        new = "12"
    elif mode == "server":
        kwargs.update(server=OBJ, settings={"connections_limit": 12})
        key = "connections-limit"
        old = "10"
        new = "12"
    else:
        kwargs.update(infobase=OBJ, scheduled_jobs_deny=True)
        key = "scheduled-jobs-deny"
        old = "off"
        new = "on"
        summary = [f"infobase : {OBJ}" + chr(10) + "name : demo"]

    def detail(value, version):
        return chr(10).join(
            [
                mode + " : " + (C if mode == "cluster" else OBJ),
                "name : demo",
                key + " : " + value,
                "data-version : " + version,
            ]
        )

    def apply(version, test, compliant=False):
        monkeypatch.setitem(state.__opts__, "test", test)
        responses = [
            *summary,
            detail(new if compliant else old, "00ab"),
            "",
            detail(new, "00cd"),
        ]
        run = Mock(side_effect=responses)
        monkeypatch.setattr(RacClient, "run", run)
        result = state.managed("demo", expected_data_version=version, **kwargs)
        return result, [
            c.args[0] for c in run.call_args_list if c.args[0][1] == "update"
        ]

    return apply


@pytest.mark.parametrize("dry", [False, True])
def test_stale_before_write(subject, dry):
    ret, writes = subject("00ac", dry)
    assert ret["result"] is False and ret["changes"] == {} and not writes
    assert "RAC_VERSION_CONFLICT" in ret["comment"]


def test_current_version_and_identical_repeat(subject):
    plan, none = subject("00ab", True)
    assert plan["result"] is None and not none
    ret, writes = subject("00ab", False)
    assert (
        ret["result"] is True
        and len(writes) == 1
        and "--data-version=00ab" in writes[0]
    )
    assert ret["changes"] == plan["changes"]
    again, none = subject("00aa", False, True)
    assert again["result"] is True and again["changes"] == {} and not none


@pytest.mark.parametrize("invalid", [True, 32, "", "--password=hidden", "ab:cd"])
def test_invalid_token_cannot_authorize_even_noop(subject, invalid):
    ret, writes = subject(invalid, False, True)
    assert ret["result"] is False and not writes
    assert "VERSION_INVALID" in ret["comment"] and "hidden" not in ret["comment"]


@pytest.mark.parametrize("test", [True, False])
def test_unsupported_lifetime_never_partial(monkeypatch, test):
    from saltext.onec.modules import onec_cluster
    from saltext.onec.utils.transport import SettingsError

    current = f"""cluster : {C}
name : active
lifetime-limit : 0
data-version : 01"""
    run = Mock(return_value=current)
    monkeypatch.setattr(RacClient, "run", run)
    with pytest.raises(SettingsError, match="LIFETIME_UNVERIFIED"):
        onec_cluster.update(C, {"name": "new", "lifetime_limit": 86400}, test=test)
    assert onec_cluster.update(C, {"lifetime_limit": 0}, test=test) == {}
    assert all(c.args[0][:2] == ["cluster", "info"] for c in run.call_args_list)


def test_native_conflict_is_not_success_from_concurrent_writer(monkeypatch):
    from saltext.onec.modules import onec_server
    from saltext.onec.utils.transport import SettingsError, _failure

    before = f"""server : {OBJ}
connections-limit : 12
data-version : 01"""
    after = before.replace("limit : 12", "limit : 17").replace(
        "version : 01", "version : 02"
    )
    error = _failure(
        "rac",
        "Данные были изменены или удалены другим пользователем. Необходимо перечитать данные и начать редактировать заново. private",
    )
    run = Mock(side_effect=[before, error, after])
    monkeypatch.setattr(RacClient, "run", run)
    with pytest.raises(SettingsError, match="RAC_VERSION_CONFLICT") as exc:
        onec_server.update(
            C, OBJ, {"connections_limit": 17}, expected_data_version="01", test=False
        )
    assert "private" not in str(exc.value)
    assert [c.args[0][1] for c in run.call_args_list] == ["info", "update", "info"]


def test_native_conflict_not_unknown_outcome_for_rules_or_removal():
    from saltext.onec.clients import common, rules
    from saltext.onec.utils.transport import SettingsError, _failure

    err = _failure("rac", "Данные были изменены или удалены другим пользователем.")
    client = Mock()
    client.auth.return_value = []
    client.run.side_effect = [err]
    with pytest.raises(SettingsError, match="RAC_VERSION_CONFLICT"):
        common._remove_once(client, ["cluster", "admin", "remove"])
    client.run.side_effect = ["data-version : 01", err, "data-version : 02"]
    with pytest.raises(SettingsError, match="RAC_VERSION_CONFLICT"):
        rules.rules_managed(client, C, OBJ, [{"rule-type": "auto"}], test=False)
