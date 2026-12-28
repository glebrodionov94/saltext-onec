"""Contracts across the execution and state boundaries, without live RAC."""

from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_rule as rules
from saltext.onec.states import onec_rule as state
from saltext.onec.utils.errors import (
    CommandError,
    InvocationError,
    PartialChangeError,
    SettingsError,
    VersionConflict,
)

C = "12345678-1234-4234-8234-123456789abc"
S = "22345678-1234-4234-8234-123456789abc"
ID = "32345678-1234-4234-8234-123456789abc"
V = "data-version : aa"
FIRST = (
    f"rule : {ID}\nrule-type : auto\nobject-variant : connection\n"
    "infobase-name : \napplication-ext : \npriority : 0\nactive : no\n\ndata-version : bb"
)


@pytest.fixture
def client(private_minion, monkeypatch):
    obj = Mock()
    obj.auth.return_value = []
    monkeypatch.setattr(rules, "_client", lambda profile: obj)
    return obj


@pytest.mark.parametrize(
    "failure,code",
    [
        (SettingsError("RAC_ACCESS_DENIED: CANARY"), "RAC_ACCESS_DENIED"),
        (SettingsError("RAC_CONFLICT: CANARY"), "RAC_CONFLICT"),
        (VersionConflict("CANARY"), "RAC_VERSION_CONFLICT"),
        (CommandError("RAC_CONFLICT: CANARY"), "RAC_CONFLICT"),
        ("", "RULE_UNCONFIRMED"),
    ],
)
def test_state_only_verified_rule_prefix(client, monkeypatch, failure, code):
    monkeypatch.setattr(state, "__opts__", dict(rules.__opts__, test=False))
    monkeypatch.setattr(state, "__salt__", {"onec_rule.reconcile": rules.reconcile})
    client.run.side_effect = [V, f"rule : {ID}", FIRST, failure, "CANARY"]
    result = state.managed(
        "policy", [{"rule_type": "auto"}, {"rule_type": "never"}], cluster=C, server=S
    )
    assert result["result"] is False and "CANARY" not in str(result)
    assert code in result["comment"], result
    assert result["changes"] == {
        "rules": {"operations": [{"action": "insert", "position": 0, "rule": ID}]}
    }
    assert [
        c.args[0][1] for c in client.run.call_args_list if c.args[0][1] != "list"
    ] == ["insert", "insert"]


LICENSE = {"object_type": "LicenseService", "rule_type": "always"}


@pytest.mark.parametrize("opt_in", [False, True])
@pytest.mark.parametrize(
    "fn,kwargs",
    [
        (rules.ensure, dict(LICENSE, position=False)),
        (rules.ensure, dict(LICENSE, priority=True)),
        (rules.remove, dict(LICENSE, rule_type=None)),
        (rules.reconcile, dict(rules=[LICENSE, LICENSE])),
        (rules.reconcile, dict(rules=[LICENSE, {"rule_type": "invalid"}])),
        (rules.reconcile, dict(rules=[LICENSE], prune=1)),
    ],
)
def test_invalid_before_license_or_inventory(client, opt_in, fn, kwargs):
    client.run.side_effect = AssertionError("unexpected I/O")
    with pytest.raises(InvocationError):
        fn(C, S, **kwargs, allow_unversioned=opt_in)
    client.auth.assert_not_called()
    client.run.assert_not_called()


@pytest.mark.parametrize("code", ["RAC_DECODE", "RAC_OUTPUT_LIMIT"])
def test_unreadable_insert_ack_is_not_verified_by_another_writers_row(client, code):
    client.run.side_effect = [V, CommandError(f"{code}: CANARY"), FIRST]
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED") as exc:
        rules.reconcile(C, S, [{"rule_type": "auto"}], test=False)
    assert not isinstance(exc.value, PartialChangeError) and "CANARY" not in str(
        exc.value
    )
    assert client.run.call_count == 2


def test_failed_third_step_reports_only_confirmed_move_and_remove(client):
    auto = FIRST.split("data-version")[0]
    always = auto.replace(ID, S).replace("auto", "always")
    never = auto.replace(ID, C).replace("auto", "never")
    client.run.side_effect = [
        always + auto + never + V,
        "",
        auto + always + never + V,
        "",
        auto + always + V,
        SettingsError("RAC_ACCESS_DENIED: CANARY"),
    ]
    with pytest.raises(PartialChangeError, match="RAC_ACCESS_DENIED.*2 of 3") as exc:
        rules.reconcile(C, S, [{"rule_type": "auto"}], prune=True, test=False)
    assert exc.value.changes == {
        "rules": {
            "operations": [
                {"action": "move", "position": 0, "rule": ID},
                {"action": "remove", "position": 2, "rule": C},
            ]
        }
    }
    assert "CANARY" not in str(exc.value)


@pytest.mark.parametrize(
    "mode", ["service", "service-setting-server", "service-setting-cluster"]
)
def test_invalid_service_scope_before_credentials(client, monkeypatch, mode):
    from saltext.onec.clients import runtime
    from saltext.onec.clients.inventory import inventory
    from saltext.onec.modules import onec_service

    monkeypatch.setattr(runtime, "RacClient", lambda *args: client)
    client.run.side_effect = AssertionError("unexpected I/O")
    with pytest.raises(InvocationError):
        if mode == "service":
            onec_service.list_("invalid")
        else:
            inventory(
                client, mode, C, "invalid" if mode.endswith("server") else S, None
            )
    client.auth.assert_not_called()
    client.run.assert_not_called()
