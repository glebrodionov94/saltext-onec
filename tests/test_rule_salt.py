"""Salt-facing rule selection, no network."""

from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_rule as api
from saltext.onec.states import onec_rule as state
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
R = "abcdef01-1234-4321-8123-123456789abe"
LICENSE = "type : 0\ndescr : Сервис лицензирования\n"


@pytest.fixture
def client(private_minion, monkeypatch):
    obj = Mock()
    obj.auth.return_value = []
    monkeypatch.setattr(api, "_client", lambda profile: obj)
    monkeypatch.setattr(
        state,
        "__salt__",
        {
            "onec_cluster.list": lambda **k: [{"cluster": C}],
            "onec_server.list": lambda **k: [
                {"server": S, "agent_port": "1640", "agent_host": "worker"}
            ],
        },
    )
    return obj


def test_licensing_selector_in_ordered_rules(client):
    client.run.side_effect = [LICENSE, "data-version : abc"]
    plan = api.reconcile(
        C, S, [{"object_type": "LicenseService", "rule_type": "always"}]
    )
    assert (
        plan["new"][0]["object_variant"] == "service"
        and plan["new"][0]["service"] == "0"
    )
    assert client.run.call_args_list[0].args[0] == ["service", "list", "--cluster=" + C]
    assert client.run.call_count == 2


@pytest.mark.parametrize(
    "reply",
    [
        "",
        LICENSE.replace("0", "1"),
        LICENSE.replace("Сервис лицензирования", "other"),
        LICENSE + "\n" + LICENSE,
        LICENSE + "cluster : " + S,
    ],
)
def test_no_unverified_license_alias(client, reply):
    client.run.return_value = reply
    with pytest.raises(SettingsError, match="RULE_SERVICE"):
        api.reconcile(
            C, S, [{"object_type": "LicenseService", "rule_type": "always"}], test=False
        )
    assert client.run.call_count == 1


@pytest.mark.parametrize(
    "extras",
    [
        {"service": "0"},
        {"object_variant": "connection"},
        {"object-variant": "service"},
        {"object-type": ""},
    ],
)
def test_conflicting_selectors_before_io(client, extras):
    with pytest.raises(InvocationError if "object-type" in extras else SettingsError):
        api.reconcile(
            C, S, [{"object_type": "LicenseService", "rule_type": "always", **extras}]
        )
    client.run.assert_not_called()


def test_state_and_idempotent_target(client):
    state.__salt__.update(
        {"onec_rule.ensure": api.ensure, "onec_rule.remove": api.remove}
    )
    blank = "data-version : abc"
    row = f"rule : {R}\nobject-variant : service\nservice : 0\ninfobase-name : \napplication-ext : \nrule-type : always\npriority : 0\nactive : no\n\ndata-version : def"
    client.run.side_effect = [
        LICENSE,
        blank,
        LICENSE,
        blank,
        "rule : " + R,
        row,
        LICENSE,
        row,
        row,
        row,
        LICENSE,
        row,
        "",
        blank,
        LICENSE,
        blank,
    ]
    kw = dict(
        name="license",
        agent_host="worker",
        agent_port=1640,
        object_type="LicenseService",
        rule_type="always",
        connection={"ras": "localhost:2545"},
    )
    assert state.present(**kw, position=0)["result"] is None
    state.__opts__["test"] = False
    for wanted in [True, False]:
        result = state.present(**kw, position=0)
        assert result["result"] is True and bool(result["changes"]) == wanted, result
    assert api.pending(C, S) == [api.info(C, S, R)]
    for wanted in [True, False]:
        result = state.absent(**kw)
        assert result["result"] is True and bool(result["changes"]) == wanted, result
    writes = [c.args[0] for c in client.run.call_args_list if c.args[0][1] != "list"]
    assert [a[1] for a in writes] == ["insert", "remove"]
    assert "--service=0" in writes[0] and "--rule=" + R in writes[1]
    assert all("--server=" + S in a and "--cluster=" + C in a for a in writes)
