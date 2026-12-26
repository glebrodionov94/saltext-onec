"""Regression checks at the Salt invocation and RAC transport boundaries."""

import subprocess
from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec, onec_admin, onec_cluster, onec_infobase
from saltext.onec.modules import onec_health as health
from saltext.onec.states import onec_cluster as clusters
from saltext.onec.states import onec_infobase as ib_state
from saltext.onec.states import onec_server as servers
from saltext.onec.utils import transport


@pytest.mark.parametrize(
    "message",
    [
        "authentication failed",
        "unknown option",
        "license: corp license",
        "access denied",
        "not found",
        "already exists",
        "cluster administrator is not authenticated",
        "agent administrator is not authenticated",
        "unknown option: --get-data-version",
        "data has been modified or deleted by another user",
    ],
)
def test_only_explicit_refusals(message):
    err = transport._failure("rac", message)
    from saltext.onec.utils import errors

    assert errors.is_refusal(err)
    assert not errors.is_refusal(transport.CommandError("RAC_TIMEOUT: RAC_AUTH"))
    assert not errors.is_refusal(transport.CommandError("RAC_AUTH_EXTRA"))


C = "12345678-1234-4234-8234-123456789abc"
S = "32345678-1234-4234-8234-123456789abc"


@pytest.mark.parametrize("action", ["enable", "disable"])
@pytest.mark.parametrize("host", ["Node", None])
def test_original_endpoint_reaches_toggle(monkeypatch, action, host):
    method = Mock(return_value={})
    monkeypatch.setattr(servers, "__opts__", {"test": True})
    monkeypatch.setattr(
        servers,
        "__salt__",
        {
            "onec_server.list": lambda **kw: [
                dict(server=S, agent_host="node", agent_port="1540")
            ],
            "onec_server." + action: method,
        },
    )
    opts = dict(cluster=C, agent_host=host, agent_port=1540)
    result = getattr(servers, action + "d")("NODE", **opts)
    assert result["result"] is True
    assert method.call_args.kwargs["expected_agent_host"] == (host or "NODE")
    assert method.call_args.kwargs["expected_agent_port"] == 1540
    assert method.call_args.kwargs["server"] == S
    getattr(servers, action + "d")("label", cluster=C, server=S)
    assert "expected_agent_host" not in method.call_args.kwargs


@pytest.mark.parametrize(
    "bad",
    [
        {"result": False},
        {"changes": {}},
        {"comment": "ok"},
        {"write_error": 23, "reconciled_after_error": True},
        {"plan_only": True},
        {"unversioned": True},
        {"plan_only": False, "key": True},
        {"write_error": "PRIVATE", "key": True, "reconciled_after_error": True},
    ],
)
def test_bad_changes_never_success(monkeypatch, bad):
    monkeypatch.setattr(clusters, "__opts__", {"test": True})
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": lambda **kw: bad})
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"})
    assert ret["result"] is False and ret["changes"] == {} and "PRIVATE" not in str(ret)


@pytest.mark.parametrize("test", [True, False])
@pytest.mark.parametrize(
    "bad",
    [
        {"Result": "PRIVATE"},
        {" changes ": "PRIVATE"},
        {"COMMENT": "PRIVATE"},
        {"plan-only": True},
        {" UNVERSIONED ": True},
        {"reconciled-after-error": True},
        {"write-error": "PRIVATE"},
        {" Write Error ": "PRIVATE"},
        {"fields": [{"new": {"write_error": "PRIVATE"}}]},
        {"fields": [{"Write-Error": "PRIVATE"}]},
        {"fields": {"reconciled_after_error": "PRIVATE"}},
        {"fields": {"reconciled_without_uuid": "PRIVATE"}},
    ],
)
def test_reserved_change_keys_fail_closed(private_minion, monkeypatch, test, bad):
    clusters.__opts__["test"] = test
    update = Mock(return_value={"name": {"old": "old", "new": "lab"}, **bad})
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": update})
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"})
    update.assert_called_once()
    assert ret["result"] is False and ret["changes"] == {}
    assert "INVALID_RESULT" in ret["comment"] and "PRIVATE" not in str(ret)


@pytest.mark.parametrize("test", [True, False])
@pytest.mark.parametrize(
    "guard", [{"write_policy": "strict"}, {"expected_data_version": "aa"}]
)
def test_guarded_change_cannot_be_unversioned(private_minion, monkeypatch, test, guard):
    clusters.__opts__["test"] = test
    update = Mock(
        return_value={"name": {"old": "PRIVATE", "new": "lab"}, "unversioned": True}
    )
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": update})
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"}, **guard)
    update.assert_called_once()
    assert ret["result"] is False and ret["changes"] == {}
    assert "INVALID_RESULT" in ret["comment"] and "PRIVATE" not in str(ret)


def test_strict_preview_only_keeps_genuine_changes(private_minion, monkeypatch):
    clusters.__opts__["test"] = True
    changes = {"name": {"old": "old", "new": "lab"}}
    update = Mock(return_value={**changes, "plan_only": True})
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": update})
    ret = clusters.managed(
        "lab", cluster=C, settings={"name": "lab"}, write_policy="strict"
    )
    assert ret["result"] is None and ret["changes"] == changes
    assert "RAC_VERSION_REQUIRED" in ret["comment"]


def test_nested_params_are_isolated(monkeypatch):
    def mutate(**kw):
        kw["settings"]["a"][0]["b"] = "oops"
        return {}

    params = {"a": [{"b": 1}]}
    monkeypatch.setattr(clusters, "__opts__", {"test": True})
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": mutate})
    assert clusters.managed("lab", cluster=C, settings=params)["result"] is True
    assert params == {"a": [{"b": 1}]}


@pytest.mark.parametrize("kind", ["salt", "input", "settings", "command"])
def test_safe_salt_errors(monkeypatch, kind):
    if kind in ("salt", "input"):
        from saltext.onec.utils import errors

        cls = errors.SaltCommandError if kind == "salt" else errors.SaltInputError
    else:
        cls = transport.SettingsError if kind == "settings" else transport.CommandError

    def fail(**kw):
        raise cls("RAC_AUTH_AGENT: PRIVATE")

    monkeypatch.setattr(clusters, "__opts__", {"test": True})
    monkeypatch.setattr(clusters, "__salt__", {"onec_cluster.update": fail})
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"})
    assert ret["result"] is False and ret["changes"] == {} and "PRIVATE" not in str(ret)
    monkeypatch.setattr(health, "__context__", {})
    monkeypatch.setattr(health, "__salt__", {"onec.version": fail})
    check = health.check()
    assert (
        not check["healthy"]
        and "PRIVATE" not in str(check)
        and health.__context__["retcode"] == 1
    )


@pytest.mark.parametrize("operation", ["update", "ensure"])
def test_ib_description_never_in_public_diff(monkeypatch, operation):
    raw = {"descr": {"old": "PRIVATE-old", "new": "PRIVATE-new"}}
    monkeypatch.setattr(
        onec_infobase._ib,
        "update" if operation == "update" else "infobase_present",
        Mock(return_value=raw),
    )
    kwargs = dict(name="ERP", cluster=C, descr="PRIVATE-new")
    if operation == "ensure":
        kwargs.update(db_name="erp", db_server="db")
    func = getattr(onec_infobase, operation)
    changes = func(**kwargs)
    assert changes == {"descr": {"changed": True}}
    assert raw["descr"]["old"] == "PRIVATE-old"
    monkeypatch.setattr(ib_state, "__opts__", {"test": True})
    monkeypatch.setattr(ib_state, "__salt__", {"onec_infobase." + operation: func})
    state = ib_state.managed if operation == "update" else ib_state.present
    result = state(**kwargs)
    assert (
        result["result"] is None
        and result["changes"] == changes
        and "PRIVATE" not in str(result)
    )


def test_timeout_has_no_argv_context(monkeypatch, tmp_path):
    def fail(argv, *args):
        raise subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(transport, "_capture", fail)
    conn = transport.Connection(tmp_path, "localhost:1545", 1, "utf-8", 1024)
    conn.binary("rac").touch()
    with pytest.raises(transport.CommandError, match="RAC_TIMEOUT") as err:
        transport.run(conn, "rac", ["--pwd=PRIVATE"])
    assert err.value.__context__ is None


def test_scan_error_is_safe(monkeypatch):
    monkeypatch.setattr(
        onec._discovery, "roots", Mock(side_effect=PermissionError("PRIVATE"))
    )
    with pytest.raises(transport.CommandError, match="PLATFORM_IO") as err:
        onec.versions()
    assert "PRIVATE" not in str(err.value)


def test_invalid_admin_flag_never_disclosed(monkeypatch):
    from saltext.onec.clients.rac import RacClient

    monkeypatch.setattr(
        RacClient,
        "run",
        lambda *a: (
            "name : ops\nauth : pwd\npassword-auth-from-localhost-only : PRIVATE\n\ndata-version : aa"
        ),
    )
    with pytest.raises(transport.SettingsError, match="ADMIN_SCHEMA"):
        onec_admin.info("ops", "agent")


@pytest.mark.parametrize(
    "bad",
    [
        False,
        [],
        {"password": "PRIVATE"},
        {"timeout": False},
        {"ras": "host:99999"},
        {"platform_version": "nonsense"},
    ],
)
def test_invalid_connection_is_a_salt_invocation_error(bad, monkeypatch, tmp_path):
    from saltext.onec.utils import discovery, errors

    monkeypatch.setattr(discovery, "roots", lambda: [])
    with pytest.raises(errors.SaltInputError) as error:
        onec_cluster.list_(connection=bad)
    assert not isinstance(error.value, errors.SaltCommandError)
    assert "PRIVATE" not in str(error.value)


def test_admin_invalid_uuid_and_profile_are_not_login_failures(monkeypatch):
    from saltext.onec.utils import errors

    monkeypatch.setattr(onec_admin, "__opts__", {})
    monkeypatch.setattr(
        onec_admin,
        "__pillar__",
        {"onec": {"credentials": {"ref": {"user": "boss", "password": "PRIVATE"}}}},
    )
    with pytest.raises(errors.SaltInputError, match="UUID"):
        onec_admin.verify("cluster", "ref", cluster="bad-uuid")
    with pytest.raises(errors.SaltInputError, match="PROFILE_UNKNOWN"):
        onec_admin.verify("agent", "ref", profile="missing")
    with pytest.raises(errors.SaltInputError):
        onec_admin.list_(scope="bad")


def test_real_salt_classes_or_pure_unit_fallback():
    from saltext.onec.utils import errors

    assert issubclass(errors.InvocationError, errors.SaltInputError)
    assert not issubclass(errors.InvocationError, errors.SaltCommandError)
    assert issubclass(transport.CommandError, errors.SaltCommandError)
    assert issubclass(transport.VersionConflict, errors.SaltCommandError)
    try:
        from salt.exceptions import CommandExecutionError, SaltInvocationError
    except ModuleNotFoundError as ex:
        assert ex.name == "salt"
    else:
        assert errors.SaltInputError is SaltInvocationError
        assert errors.SaltCommandError is CommandExecutionError


@pytest.mark.parametrize(
    "kw",
    [
        {"write_policy": "always"},
        {"test": "False"},
        {"settings": {"bogus": 0}},
        {"settings": {"expiration_timeout": -1}},
        {"cluster": "bad"},
        {"settings": {"load-balancing-mode": "fast"}},
        {"settings": None},
    ],
)
def test_invalid_update_rejected_as_input_before_io(kw, monkeypatch):
    from saltext.onec.clients.rac import RacClient
    from saltext.onec.utils.errors import InvocationError

    run = Mock(side_effect=AssertionError("unexpected I/O"))
    monkeypatch.setattr(RacClient, "run", run)
    opts = {"cluster": C, "settings": {"name": "lab"}, **kw}
    with pytest.raises(InvocationError):
        onec_cluster.update(**opts)
    run.assert_not_called()


def test_corrupt_response_is_not_an_invocation_error(monkeypatch):
    from saltext.onec.clients.rac import RacClient
    from saltext.onec.utils.errors import SaltCommandError

    monkeypatch.setattr(
        RacClient, "run", lambda *args: "cluster : bad\nname : lab\ndata-version : aa"
    )
    with pytest.raises(SaltCommandError):
        onec_cluster.info(C)


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Db-Pwd",
        "cluster_pwd",
        "agent-password",
        "token",
        "secret",
        "argv",
        "private_key",
    ],
)
def test_private_nested_result_is_not_logged(monkeypatch, key):
    monkeypatch.setattr(clusters, "__opts__", {"test": True})
    response = {"fields": [{"new": {key: "PRIVATE"}}]}
    monkeypatch.setattr(
        clusters, "__salt__", {"onec_cluster.update": lambda **kw: response}
    )
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"})
    assert ret["result"] is False and ret["changes"] == {} and "PRIVATE" not in str(ret)


def test_ambiguous_salt_result_with_both_plan_and_apply(monkeypatch):
    monkeypatch.setattr(clusters, "__opts__", {"test": False})
    response = {"plan_only": True, "action": "changed"}
    monkeypatch.setattr(
        clusters, "__salt__", {"onec_cluster.update": lambda **kw: response}
    )
    ret = clusters.managed("lab", cluster=C, settings={"name": "lab"})
    assert ret["result"] is False and not ret["changes"]
