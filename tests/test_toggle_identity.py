"""Pin the discovered endpoint across execution and lifecycle reads, with no RAC."""

from unittest.mock import Mock, call

import pytest

from saltext.onec.clients import servers
from saltext.onec.modules import onec_server as api
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

C = "10000000-0000-0000-0000-000000000001"
M = "20000000-0000-0000-0000-000000000001"
S = "20000000-0000-0000-0000-000000000002"
LIST = ["server", "list", "--cluster=" + C]
EXPECTED = {"expected_agent_host": "WORKER.lab", "expected_agent_port": 1640}


def inventory(enabled):
    return f"""server : {M}
agent-host : main.lab
agent-port : 1540
port-range : 1560:1591
using : main
enabled : yes
status : active

server : {S}
agent-host : worker.lab
agent-port : 1640
port-range : 1660:1691
using : normal
enabled : {enabled}
status : active
"""


@pytest.fixture
def client(private_minion, monkeypatch):
    fake = Mock()
    fake.auth.return_value = []
    monkeypatch.setattr(api, "_client", lambda profile: fake)
    return fake


@pytest.mark.parametrize("op", [api.enable, api.disable])
@pytest.mark.parametrize("enabled", ["yes", "no"])
@pytest.mark.parametrize("preview", [True, False])
@pytest.mark.parametrize("old,new", [("worker.lab", "other.lab"), ("1640", "1641")])
def test_moved_before_plan_noop_wait_or_write(client, op, enabled, preview, old, new):
    client.run.return_value = inventory(enabled).replace(old, new)
    opts = {"wait_idle": True} if op is api.disable else {}
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        op(C, S, test=preview, **opts, **EXPECTED)
    client.run.assert_called_once_with(LIST)


@pytest.mark.parametrize("op", [servers.enabled, servers.disabled])
@pytest.mark.parametrize(
    "host,port",
    [
        (None, 1640),
        ("worker.lab", None),
        ("", 1640),
        (" worker.lab", 1640),
        (1, 1640),
        ("worker.lab", "1640"),
        ("worker.lab", 1640.0),
        ("worker.lab", True),
        ("worker.lab", 0),
        ("worker.lab", 65536),
    ],
)
def test_invalid_expectation_before_io(client, op, host, port):
    client.run.return_value = inventory("yes")
    with pytest.raises(InvocationError):
        op(client, C, S, expected_agent_host=host, expected_agent_port=port)
    client.auth.assert_not_called()
    client.run.assert_not_called()


def test_refusal_cannot_be_reconciled_as_success(client):
    client.run.side_effect = [
        inventory("no"),
        CommandError("RAC_VERSION_CONFLICT: rejected"),
        inventory("yes"),
    ]
    with pytest.raises(CommandError, match="RAC_VERSION_CONFLICT"):
        api.enable(C, S, test=False, **EXPECTED)
    assert client.run.call_args_list == [
        call(LIST),
        call(["server", "enable", "--cluster=" + C, "--server=" + S]),
        call(LIST),
    ]


@pytest.mark.parametrize("op", [api.enable, api.disable])
@pytest.mark.parametrize(
    "field", ["agent-host : worker.lab", "agent-port : 1640", "1640"]
)
def test_missing_or_invalid_inventory_endpoint(client, op, field):
    client.run.return_value = inventory("yes").replace(
        field, "bad" if field == "1640" else ""
    )
    with pytest.raises(SettingsError):
        op(C, S, test=False, **EXPECTED)
    client.run.assert_called_once_with(LIST)


@pytest.mark.parametrize("after_sleep", [False, True])
def test_disable_rechecks_full_inventory_on_each_poll(client, monkeypatch, after_sleep):
    snapshot = Mock(
        side_effect=[{"idle": False, "unknown": 0}, {"idle": True, "unknown": 0}]
    )
    sleep = Mock()
    monkeypatch.setattr(servers, "_snapshot", snapshot)
    monkeypatch.setattr(servers.time, "sleep", sleep)
    before = inventory("yes")
    moved = before.replace("1640", "1641")
    client.run.side_effect = [before, before, moved] if after_sleep else [before, moved]
    with pytest.raises(SettingsError, match="inventory changed"):
        api.disable(C, S, test=False, wait_idle=True, **EXPECTED)
    assert sleep.call_count == int(after_sleep)
    assert snapshot.call_count == 1 + int(after_sleep)
    assert all(c.args == (LIST,) for c in client.run.call_args_list)


@pytest.mark.parametrize(
    "op,old,new", [(api.enable, "no", "yes"), (api.disable, "yes", "no")]
)
@pytest.mark.parametrize("host", ["Worker.LAB", "replacement.lab"])
@pytest.mark.parametrize("reply", ["", CommandError("RAC_TIMEOUT: lost")])
def test_verify_endpoint_after_single_write(client, op, old, new, host, reply):
    before = inventory(old)
    proc = f"process : {C}\nserver : {S}\nconnections : 0"
    preflight = (
        [proc, proc, "", "", "", "", proc, proc, before] if op is api.disable else []
    )
    after = inventory(new).replace("worker.lab", host)
    client.run.side_effect = [before, *preflight, reply, after]
    if host == "replacement.lab":
        with pytest.raises(CommandError, match="not confirmed"):
            op(C, S, test=False, **EXPECTED)
    else:
        result = op(C, S, test=False, **EXPECTED)
        assert result["enabled"] == {"old": old, "new": new}
        assert result.get("reconciled_after_error", False) is bool(reply)
    writes = [c.args[0] for c in client.run.call_args_list if c.args[0][1] != "list"]
    assert writes == [["server", op.__name__, "--cluster=" + C, "--server=" + S]]
    assert client.run.call_args == call(LIST)
