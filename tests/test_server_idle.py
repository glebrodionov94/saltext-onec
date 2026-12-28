"""Bounded preflight, real Salt adapter and writer lock, no live RAC."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import rac, servers
from saltext.onec.modules import onec_server as api
from saltext.onec.states import onec_server as state
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
M = "abcdef01-1234-4321-8123-123456789abe"
T = "abcdef01-1234-4321-8123-123456789abf"
MAIN = f"server : {M}\nagent-host : master\nagent-port : 1540\nport-range : 1560:1591\nusing : main\nenabled : yes\nstatus : active\n\n"
ALL = MAIN + MAIN.replace(M, S).replace("main", "normal").replace("master", "second")
P = "abcdef01-1234-4321-8123-123456789ac0"
Q = "abcdef01-1234-4321-8123-123456789ac1"
X = "abcdef01-1234-4321-8123-123456789ac2"
IDLE_PROCESS = f"process : {P}\nserver : {S}\nconnections : 0\nsessions : 0"
CONN = f"connection : {X}\nprocess : {Q}\napplication : 1CV8\nsession-number : 7"
SESSION = (
    f"session : {T}\nprocess : {Q}\nconnection : {X}\napp-id : 1CV8\nsession-id : 7"
)


def cluster_polls(fake, connection=CONN, session=SESSION, *, until=2):
    """Peer activity until the clock advances; target worker always idle."""
    removed = False

    def run(config, tool, args):
        nonlocal removed
        kind, action, *options = args
        assert "--cluster=" + C in options
        if action == "remove":
            removed = True
            return ""
        assert action == "list"
        if kind == "server":
            return MAIN if removed else ALL
        busy = fake.now < until
        if kind == "process":
            worker = f"process : {P}\nserver : {S}\nconnections : 0\nsessions : 0"
            if "--server=" + S in options:
                return worker
            return (
                f"{worker}\n\nprocess : {Q}\nserver : {M}\n"
                f"connections : {int(busy and bool(connection))}\n"
                f"sessions : {int(busy and bool(session))}"
            )
        return {"connection": connection, "session": session}[kind] if busy else ""

    fake.cli.side_effect = run


@pytest.fixture
def fake(private_minion, monkeypatch):
    clock = Mock()
    clock.now = 0
    clock.monotonic = lambda: clock.now
    clock.sleep.side_effect = lambda n: setattr(clock, "now", clock.now + n)
    monkeypatch.setattr(servers, "time", clock)
    monkeypatch.setattr(rac, "time", clock, raising=False)
    monkeypatch.setitem(api.__opts__, "onec", {"bin_dir": private_minion})
    monkeypatch.setattr(
        state,
        "__salt__",
        {"onec_server.remove": api.remove, "onec_server.disable": api.disable},
    )
    clock.cli = Mock()
    monkeypatch.setattr(rac, "run", clock.cli)
    return clock


@pytest.mark.parametrize(
    "connection,session",
    [
        (f"connection : {X}", ""),
        ("", f"session : {T}"),
        (CONN + f"\ncluster : {M}", ""),
        (CONN, SESSION + f"\ncluster : {M}"),
        (CONN.replace(Q, P), ""),
        (CONN.replace(Q, T), ""),
        (CONN, SESSION + f"\nserver : {S}"),
        (CONN, SESSION.replace("session-id : 7", "session-id : 8")),
        (CONN + "\napp-id : RAS", SESSION),
        (CONN, SESSION.replace("1CV8", "RAS")),
        (CONN + "\nblocked-by-ls : invalid", SESSION),
        (CONN + "\nblocked-by-ls : ", SESSION),
        (CONN, SESSION + "\nsession-number : 8"),
        (CONN, SESSION.replace(Q, P)),
        (CONN + f"\n\nconnection : {T}", SESSION),
    ],
)
def test_uncertain_cluster_never_retries_into_empty_poll(fake, connection, session):
    cluster_polls(fake, connection, session)
    with pytest.raises(SettingsError) as error:
        api.remove(C, S, S, test=False, wait_idle=True)
    assert "DRAIN_TIMEOUT" not in str(error.value)
    fake.sleep.assert_not_called()
    assert all(c.args[-1][1] == "list" for c in fake.cli.call_args_list)


@pytest.mark.parametrize(
    "connection,session",
    [(CONN, SESSION), (CONN, ""), ("", f"session : {T}\nprocess : {Q}")],
)
def test_held_until_cluster_quiet(fake, connection, session):
    cluster_polls(fake, connection, session)
    result = api.remove(
        C, S, S, test=False, wait_idle=True, drain_interval=2, drain_timeout=9
    )
    assert result == {"server": {"old": S, "new": None}}
    assert fake.now == 2
    writes = [c.args for c in fake.cli.call_args_list if c.args[-1][1] != "list"]
    assert len(writes) == 1 and writes[0][-1][1] == "remove"
    assert writes[0][0].timeout == 60
    assert fake.cli.call_args_list[1].args[0].timeout == 9
    assert fake.cli.call_args_list[-3].args[0].timeout == 7


@pytest.mark.parametrize("fn", ["disabled", "absent"])
@pytest.mark.parametrize("dry", [True, False])
def test_busy_and_timeout_no_write(fake, fn, dry):
    state.__opts__["test"] = dry
    cluster_polls(fake, until=3)
    extra = {"confirm": S} if fn == "absent" else {}
    result = getattr(state, fn)(
        "test",
        cluster=C,
        server=S,
        wait_idle=True,
        drain_interval=2,
        drain_timeout=3,
        **extra,
    )
    assert result["result"] is False and not result["changes"]
    assert ("sessions" if dry else "DRAIN_TIMEOUT") in result["comment"], result
    assert fake.now == (0 if dry else 3)
    assert fake.sleep.call_count == (0 if dry else 2)
    assert all(c.args[-1][1] == "list" for c in fake.cli.call_args_list)


@pytest.mark.parametrize(
    "args",
    [
        {"wait_idle": 1},
        {"activity_scope": "other"},
        {"drain_timeout": False},
        {"drain_timeout": 0},
        {"drain_timeout": 999999},
        {"drain_interval": 0},
        {"drain_interval": 1.2},
        {"drain_interval": -1},
    ],
)
def test_invalid_wait_before_io(fake, args):
    with pytest.raises(InvocationError):
        api.remove(C, S, S, test=False, **args)
    fake.cli.assert_not_called()


def test_read_error_no_retry(fake):
    fake.cli.side_effect = [ALL, CommandError("RAC_AUTH_CLUSTER: denied")]
    with pytest.raises(CommandError, match="RAC_AUTH_CLUSTER"):
        api.disable(C, S, test=False, wait_idle=True)
    assert fake.cli.call_count == 2 and fake.now == 0


def test_wrong_cluster_cannot_be_removed(fake):
    fake.cli.return_value = ALL.replace(
        "server : " + S, "server : " + S + "\ncluster : " + M
    )
    with pytest.raises(SettingsError, match="SERVER_SCOPE"):
        api.remove(C, S, S, test=False)
    assert fake.cli.call_count == 1


def test_scope_and_idle(fake, monkeypatch):
    seen = []

    def snap(client, flags, uid, inv, *, cluster_wide):
        assert not cluster_wide
        seen.append(uid)
        assert uid == S and set(inv) == {S, M} and flags == ["--cluster=" + C]
        return dict(
            server=S,
            idle=True,
            processes=1,
            connections=0,
            sessions=0,
            internal_connections=0,
            unknown=0,
        )

    monkeypatch.setattr(servers, "_snapshot", snap, raising=False)
    fake.cli.side_effect = [ALL, ALL, ALL, ALL, ALL, ALL, "", MAIN]
    assert api.workload(C, S)["server"] == S
    assert api.wait_idle(C, S)["idle"]
    assert (
        api.remove(C, S, S, activity_scope="server", test=False)["server"]["old"] == S
    )
    assert seen == [S] * 3 and not fake.now


def test_busy_scope_and_server_change(fake, monkeypatch):
    monkeypatch.setattr(
        servers,
        "_snapshot",
        lambda *args, **kwargs: {"idle": False, "unknown": 0},
        raising=False,
    )
    fake.cli.side_effect = [ALL, ALL.replace("second", "replacement")]
    with pytest.raises(SettingsError, match="changed"):
        api.remove(C, S, S, test=False, activity_scope="server", wait_idle=True)
    assert fake.now == 0 and fake.cli.call_count == 2


def test_protect_main(fake):
    fake.cli.return_value = ALL
    with pytest.raises(SettingsError, match="normal worker"):
        api.remove(C, M, M, activity_scope="server", test=False, wait_idle=True)
    assert fake.cli.call_count == 1 and not fake.now


def test_unknown_blocks_without_wait(fake, monkeypatch):
    monkeypatch.setattr(
        servers,
        "_snapshot",
        lambda *args, **kwargs: {"idle": False, "unknown": 1},
        raising=False,
    )
    fake.cli.return_value = ALL
    with pytest.raises(SettingsError, match="UNKNOWN"):
        api.wait_idle(C, S)
    assert fake.now == 0


@pytest.mark.parametrize(
    "code",
    [
        "RAC_AUTH_CLUSTER",
        "RAC_AUTH",
        "RAC_UNSUPPORTED",
        "RAC_NOT_FOUND",
        "RAC_ACCESS_DENIED",
    ],
)
def test_refusal_not_credited_as_our_removal(fake, code):
    fake.cli.side_effect = [
        ALL,
        IDLE_PROCESS,
        IDLE_PROCESS,
        "",
        "",
        "",
        "",
        IDLE_PROCESS,
        IDLE_PROCESS,
        ALL,
        CommandError(code + ": rejected"),
        MAIN,
    ]
    with pytest.raises(CommandError, match=code):
        api.remove(C, S, S, test=False)
    assert sum(c.args[-1][1] == "remove" for c in fake.cli.call_args_list) == 1


def test_ambiguous_worker_removal_still_reconciles_once(fake):
    fake.cli.side_effect = [
        ALL,
        IDLE_PROCESS,
        IDLE_PROCESS,
        "",
        "",
        "",
        "",
        IDLE_PROCESS,
        IDLE_PROCESS,
        ALL,
        CommandError("RAC_TIMEOUT: lost"),
        MAIN,
    ]
    assert api.remove(C, S, S, test=False)["reconciled_after_error"] is True
    assert sum(c.args[-1][1] == "remove" for c in fake.cli.call_args_list) == 1
