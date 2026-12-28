"""Worker contracts through the public functions; no external RAC."""

from unittest.mock import Mock
from uuid import UUID

import pytest

from saltext.onec.modules import onec_agent as agent
from saltext.onec.modules import onec_cluster as cluster
from saltext.onec.modules import onec_health as health
from saltext.onec.modules import onec_server as server
from saltext.onec.utils.errors import SettingsError

C, S, M, P, X = (str(UUID(int=n)) for n in range(10, 15))
A = "host: node\nport: 1540\nagent-user-auth-lock-duration: 60"
K = f"cluster: {C}\nname: prod\nexpiration-timeout: 0\nlifetime-limit: 7\nload-balancing-mode: memory\ndata-version: ab"
W = f"server: {S}\nagent-host: node\nagent-port: 1540\nusing: normal\nport-range: 1560:1591\nconnections-limit: 8\ndedicate-managers: none\ndata-version: ab"


@pytest.fixture
def client(private_minion, monkeypatch):
    fake = Mock()
    fake.auth.return_value = []
    for mod in (server, agent, cluster):
        monkeypatch.setattr(mod, "_client", lambda profile: fake)
    return fake


@pytest.mark.parametrize(
    "mod,args,raw,want",
    [
        (agent, (), A, dict(agent_user_auth_lock_duration=60)),
        (
            cluster,
            (C,),
            K,
            dict(name="prod", expiration_timeout=0, load_balancing_mode="memory"),
        ),
        (
            server,
            (C, S),
            W,
            dict(connections_limit=8, port_range="1560:1591", dedicate_managers="none"),
        ),
    ],
)
def test_round_trip(client, mod, args, raw, want):
    client.run.return_value = raw + "\nprivate: marker"
    row = mod.info(*args)
    assert row["settings"] == want and "marker" not in str(row)
    for key, value in want.items():
        assert row[key] == str(value) and type(row["settings"][key]) is type(value)
    for preview in (True, False):
        assert mod.update(*args, settings=row["settings"], test=preview) == {}
    assert all(c.args[0][1] == "info" for c in client.run.call_args_list)


@pytest.mark.parametrize(
    "mod,args,raw",
    [
        (agent, (), A.replace("60", "x")),
        (cluster, (C,), K.replace("timeout: 0", "timeout: -1")),
        (server, (C, S), W.replace("limit: 8", "limit: yes")),
    ],
)
def test_bad_native_value(client, mod, args, raw):
    client.run.return_value = raw
    with pytest.raises(SettingsError):
        mod.info(*args)


@pytest.mark.parametrize("detail", [True, False])
def test_foreign_server(client, detail):
    client.run.return_value = f"cluster: {M}\nserver: {S}" + (
        "\ndata-version: ab" if detail else ""
    )
    with pytest.raises(SettingsError):
        server.info(C, S) if detail else server.list_(C)


def test_health_rejects_foreign_main(client, monkeypatch):
    client.run.return_value = (
        f"cluster: {M}\nserver: {S}\nstatus: active\nenabled: yes\nusing: main"
    )
    monkeypatch.setattr(health, "__context__", {})
    monkeypatch.setattr(
        health,
        "__salt__",
        {
            "onec.version": Mock(return_value="8.5.1.1423"),
            "onec_agent.version": Mock(return_value="8.5.1.1423"),
            "onec_cluster.list": Mock(return_value=[{"cluster": C}]),
            "onec_server.list": server.list_,
        },
    )
    result = health.check(cluster=C)
    assert result["healthy"] is False and result["stage"] == "servers"
    assert health.__context__["retcode"] == 1
    client.run.assert_called_once()
    assert client.run.call_args.args[0][:2] == ["server", "list"]


@pytest.mark.parametrize("endpoint", ["host", "port"])
def test_agent_readback_identity(client, endpoint):
    changed = (
        A.replace("60", "90").replace("node", "node2")
        if endpoint == "host"
        else A.replace("60", "90").replace("1540", "1541")
    )
    client.run.side_effect = [A, A, "", changed]
    with pytest.raises(SettingsError):
        agent.update({"agent_user_auth_lock_duration": 90}, test=False)
    assert client.run.call_count == 4


NIL = str(UUID(int=0))
WORKER = W.split("\ndata-version")[0] + "\nenabled: yes\nstatus: active"
MAIN = WORKER.replace(S, M).replace("normal", "main").replace("node", "primary")
PEER = f"cluster: {X}\nname: peer\nhost: peer\nport: 2541"
CLUSTERS = PEER + f"\n\ncluster: {C}\nname: prod\nhost: primary\nport: 1541"
CALL = f"connection: {X}\napplication: AgentStandardCall\nconn-id: 0\nsession-number: 0\ninfobase: {NIL}\nprocess: {P}\nblocked-by-ls: 0"


@pytest.mark.parametrize("operation", ["disable", "remove", "cluster"])
@pytest.mark.parametrize(
    "fault",
    [
        "",
        "foreign_worker",
        "foreign_process",
        "orphan",
        "counter",
        "sessions",
        "no_process",
        "no_lock",
        f"cluster: {M}",
        f"session: {X}",
        "blocked-by-dbms: 4",
        "blocked-by-dbms: bad",
        "app-id: RAS",
        "session-id: 1",
        "user-name: operator",
    ],
)
def test_verified_cluster_guard(client, monkeypatch, operation, fault):
    monkeypatch.setattr(
        "saltext.onec.clients.servers.time.sleep",
        lambda _: pytest.fail("preview slept"),
    )
    target = M if operation == "cluster" else S
    data = {
        "cluster": CLUSTERS,
        "server": MAIN if target == M else MAIN + "\n\n" + WORKER,
        "session": "",
        "connection": CALL,
        "infobase": "",
        "process": f"process: {P}\nserver: {target}\nconnections: 1\nsessions: 0",
    }
    if fault == "foreign_worker":
        data["server"] += f"\ncluster: {X}"
    elif fault == "foreign_process":
        data["process"] += f"\ncluster: {X}"
    elif fault == "orphan":
        data["process"] = (
            data["process"].replace(P, X).replace("connections: 1", "connections: 0")
        )
    elif fault == "counter":
        data["process"] = data["process"].replace("connections: 1", "connections: 0")
    elif fault == "sessions":
        data["process"] = data["process"].replace("sessions: 0", "sessions: 1")
    elif fault == "no_process":
        data["process"] = ""
    elif fault == "no_lock":
        data["connection"] = CALL.split("\nblocked")[0]
    elif fault:
        data["connection"] += "\n" + fault

    def read(args):
        assert "list" in args
        return data[args[0]]

    client.run.side_effect = read

    def guard():
        if target == M:
            return cluster.remove("prod", C, C)
        if operation == "remove":
            return server.remove(C, S, S, wait_idle=True)
        return server.disable(C, S)

    if fault:
        with pytest.raises(SettingsError):
            guard()
    else:
        assert guard()
        assert sum(c.args[0][0] == "process" for c in client.run.call_args_list) == 4


LOCAL_MAIN = (
    MAIN.replace("primary", "NODE")
    .replace("1540", "1640")
    .replace("1560:1591", "1660:1691")
    + "\ncluster-port: 1641"
)


@pytest.mark.parametrize(
    "span",
    ["1539:1540", "1640:1640", "1641:1642", "1660:1661", "1691:1692", "1541:1542"],
)
@pytest.mark.parametrize("preview", [True, False])
def test_unsafe_range_update(client, span, preview):
    detail = W + "\ncluster-port: 1541"

    def lookup(args):
        assert args[1] in ("info", "list")
        assert "--server=" + S not in args or args[1] == "info"
        return (
            detail
            if args[1] == "info"
            else LOCAL_MAIN + "\n\n" + WORKER + "\ncluster-port: 1541"
        )

    client.run.side_effect = lookup
    with pytest.raises(SettingsError):
        server.update(C, S, {"port_range": span}, test=preview)


@pytest.mark.parametrize(
    "inventory",
    [
        MAIN,
        LOCAL_MAIN + "\n\n" + WORKER.replace("node", "other"),
        LOCAL_MAIN + "\n\n" + WORKER.replace("1560:1591", "1560:1570"),
    ],
)
def test_range_requires_consistent_inventory(client, inventory):
    client.run.side_effect = [W, inventory]
    with pytest.raises(SettingsError):
        server.update(C, S, {"port_range": "1700:1710"})


def test_safe_range_update(client):
    new = "1700:1710"
    changed = W.replace("1560:1591", new)
    client.run.side_effect = [W, LOCAL_MAIN + "\n\n" + WORKER, "", changed, changed]
    assert server.update(C, S, {"port_range": new}, test=False) == {
        "port_range": {"old": "1560:1591", "new": new}
    }
    assert server.update(C, S, {"port_range": new}, test=False) == {}
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "info",
        "list",
        "update",
        "info",
        "info",
    ]


def test_range_create_peer_cluster_port(client):
    client.run.return_value = LOCAL_MAIN
    with pytest.raises(SettingsError):
        server.ensure(C, "node", 1540, "1641:1642")


@pytest.mark.parametrize(
    "fn,args,kwargs",
    [
        (agent.update, ({"agent_user_auth_lock_duration": False},), {}),
        (agent.version, (), {"auth": True}),
        (agent.info, (), {"auth": {}}),
        (cluster.ensure, ("demo", "node", True), {}),
        (cluster.ensure, ("demo", False, 1541), {}),
        (cluster.ensure, ("demo", "node", 1541), {"agent_auth": 0}),
        (cluster.remove, ("demo", C, False), {}),
        (cluster.remove, (False, C, C), {}),
        (cluster.remove, ("demo", C, C), {"auth": []}),
        (
            cluster.update,
            (C, {"expiration_timeout": 0}),
            {"expected_data_version": True},
        ),
        (
            server.update,
            (C, S, {"connections_limit": 0}),
            {"expected_data_version": "not-hex"},
        ),
        (
            server.update,
            (C, S, {"connections_limit": 0}),
            {"expected_agent_port": False},
        ),
        (server.update, (C, S, {"port_range": "01560:1591"}), {}),
        (
            server.ensure,
            (C, "node", 1540, "1560:1591"),
            {"settings": {"connections_limit": True}},
        ),
        (server.ensure, (C, "node", 1540, "1540:1591"), {}),
        (server.remove, (C, S, M), {}),
        (server.info, (C, None), {}),
        (server.disable, (C, S), {"activity_scope": []}),
        (server.wait_idle, (C, S), {"drain_timeout": False}),
        (
            server.enable,
            (C, S),
            {"expected_agent_host": 1, "expected_agent_port": 1540},
        ),
        (server.workload, (False, S), {}),
        (server.list_, (C,), {"auth": False}),
    ],
)
def test_static_invalid(client, fn, args, kwargs):
    from saltext.onec.utils.errors import InvocationError

    with pytest.raises(InvocationError):
        fn(*args, **kwargs)
    client.run.assert_not_called()
    client.auth.assert_not_called()


@pytest.mark.parametrize("via_state", [False, True])
def test_verified_registration_not_active(client, monkeypatch, via_state):
    from saltext.onec.states import onec_server as state
    from saltext.onec.utils.errors import PartialChangeError

    sleep = Mock()
    monkeypatch.setattr("saltext.onec.clients.servers.time.sleep", sleep)
    after = (
        MAIN
        + "\n\n"
        + WORKER.replace("active", "unavailable")
        + "\npassword: CANARY\nname: private"
    )
    client.run.side_effect = [MAIN, f"server: {S}", after, after, after, after]
    params = dict(cluster=C, agent_host="node", agent_port=1540, port_range="1560:1591")
    if via_state:
        monkeypatch.setitem(state.__opts__, "test", False)
        monkeypatch.setattr(state, "__salt__", {"onec_server.ensure": server.ensure})
        ret = state.present("register-worker", **params)
        assert ret["result"] is False and "CANARY" not in str(ret)
        changes = ret["changes"]
    else:
        with pytest.raises(PartialChangeError) as err:
            server.ensure(**params, test=False)
        changes = err.value.changes
    assert changes == {
        "server": {
            "old": None,
            "new": {
                "server": S,
                "agent_host": "node",
                "agent_port": "1540",
                "port_range": "1560:1591",
                "using": "normal",
            },
        }
    }
    assert [c.args[0] for c in sleep.call_args_list] == [1, 2, 4]
    assert sum(c.args[0][1] == "insert" for c in client.run.call_args_list) == 1


@pytest.mark.parametrize(
    "mod,args,raw,key",
    [
        (agent, (), A.replace("60", "CANARY"), "agent_user_auth_lock_duration"),
        (
            cluster,
            (C,),
            K.replace("timeout: 0", "timeout: CANARY"),
            "expiration_timeout",
        ),
        (server, (C, S), W.replace("limit: 8", "limit: CANARY"), "connections_limit"),
    ],
)
def test_invalid_native_limit_never_becomes_diff(client, mod, args, raw, key):
    client.run.return_value = raw
    with pytest.raises(SettingsError) as error:
        mod.update(*args, settings={key: 1})
    assert "CANARY" not in str(error.value)
    assert client.run.call_count == 1


@pytest.mark.parametrize("span", ["1540:1542", "1541:1542"])
def test_own_port_conflict_needs_no_peer_discovery(client, span):
    client.run.return_value = W + "\ncluster-port: 1541"
    with pytest.raises(SettingsError, match="conflict"):
        server.update(C, S, {"port_range": span}, test=False)
    assert client.run.call_count == 1


@pytest.mark.parametrize("old,new", [("node", "node2"), (S, X)])
def test_unverified_registration_has_no_partial_diff(client, monkeypatch, old, new):
    from saltext.onec.utils.errors import CommandError

    monkeypatch.setattr("saltext.onec.clients.servers.time.sleep", lambda _: None)
    waiting = MAIN + "\n\n" + WORKER.replace("active", "unavailable")
    client.run.side_effect = [MAIN, f"server: {S}", waiting, waiting.replace(old, new)]
    with pytest.raises(CommandError) as err:
        server.ensure(C, "node", 1540, "1560:1591", test=False)
    assert not hasattr(err.value, "changes")
