"""Nil UUID is valid as unassigned metadata, never as a RAC target."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import clusters, rules, session
from saltext.onec.utils import parser, targets
from saltext.onec.utils.errors import InvocationError, SettingsError

NIL = "00000000-0000-0000-0000-000000000000"
C = "11111111-1234-4321-8123-123456789abc"


@pytest.mark.parametrize(
    "kind",
    ["cluster", "infobase", "server", "rule", "session", "process", "connection"],
)
def test_nil_object_identifier(kind):
    with pytest.raises(SettingsError):
        parser.rows(f"{kind} : {NIL}\nname : demo", kind)


def test_no_write_to_nil_cluster():
    client = Mock()
    client.auth.return_value = []
    with pytest.raises(SettingsError):
        rules.apply_rules(client, NIL, NIL)
    client.run.assert_not_called()


def test_no_session_lookup_with_nil_target():
    client = Mock()
    client.auth.return_value = []
    with pytest.raises(InvocationError):
        session.terminate_session(client, C, NIL, NIL)
    client.run.assert_not_called()


def test_nil_in_create_reply():
    with pytest.raises(SettingsError):
        parser.created_id("infobase : " + NIL, "infobase")


def test_nil_targets_in_states():
    with pytest.raises(targets.TargetError):
        targets.resolve({}, NIL)
    with pytest.raises(targets.TargetError):
        targets.resolve({"onec_cluster.list": lambda: [{"cluster": NIL}]}, None)
    with pytest.raises(targets.TargetError):
        targets.worker({}, C, NIL, None, None, None, None)


def test_invalid_agent_process_is_not_an_exemption():
    data = {
        "process": NIL,
        "application": "AgentStandardCall",
        "conn-id": "0",
        "session-number": "0",
        "infobase": NIL,
    }
    assert not clusters._agent_call(data)
    assert clusters._agent_call({**data, "process": C})
