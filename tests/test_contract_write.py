"""One RAC write at most; no implicit selection of an entire rule collection."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients.common import _verified_change
from saltext.onec.utils import errors, state

C = "12345678-1234-4234-8234-123456789abc"
S = "22345678-1234-4234-8234-123456789abc"


@pytest.mark.parametrize("code", ["RAC_TIMEOUT", "PRIVATE"])
def test_recovery_is_explicit(code):
    client = Mock()
    client.run.side_effect = errors.CommandError(code + ": PRIVATE")
    read = Mock(return_value={"name": "lab"})
    result = _verified_change(client, ["cluster", "update"], read, {"name": "lab"})
    assert result == {
        "reconciled_after_error": True,
        "write_error": "RAC_TIMEOUT" if code == "RAC_TIMEOUT" else "RAC_FAILED",
    }
    client.run.assert_called_once()
    read.assert_called_once()


def test_readback_failure_has_phase():
    client = Mock()
    with pytest.raises(errors.CommandError, match="RAC_UNCONFIRMED") as err:
        _verified_change(
            client,
            [],
            Mock(side_effect=errors.SettingsError("PRIVATE")),
            {"name": "lab"},
        )
    client.run.assert_called_once()
    assert "PRIVATE" not in str(err.value)


@pytest.mark.parametrize("test", [True, False])
def test_rule_id_is_never_an_endpoint(test):
    apply = Mock(return_value={})
    salt = {
        "onec_server.list": Mock(
            return_value=[{"server": S, "agent_host": "lab", "agent_port": "1540"}]
        ),
        "onec_rule.reconcile": apply,
    }
    ret = state._apply(
        salt,
        {"test": test},
        "onec_rule.reconcile",
        dict(
            name="lab",
            cluster=C,
            agent_port=1540,
            agent_host=None,
            server=None,
            rules=[],
            prune=True,
        ),
        "cluster",
        True,
        True,
    )
    assert ret["result"] is False
    apply.assert_not_called()


def test_readback_partial_only_changed_matching_fields():
    client = Mock()
    client.run.return_value = ""
    desired = {"connections-limit": "80", "infobases-limit": "25", "name": "already"}
    before = {"connections-limit": "50", "infobases-limit": "20", "name": "already"}
    with pytest.raises(errors.PartialChangeError) as err:
        _verified_change(
            client,
            ["server", "update"],
            lambda: {**before, "connections-limit": "80"},
            desired,
            before=before,
        )
    assert err.value.changes == {"connections_limit": {"old": "50", "new": "80"}}
    client.run.assert_called_once()
