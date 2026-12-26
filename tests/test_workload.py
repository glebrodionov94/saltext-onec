"""Worker snapshots use only read-only, scoped RAC fixtures."""

from collections import Counter
from copy import deepcopy
from uuid import UUID

import pytest

from saltext.onec.utils.transport import SettingsError

CLUSTER, TARGET, PEER, P, Q, C, S, OTHER = (str(UUID(int=n)) for n in range(10, 18))
NIL = str(UUID(int=0))
FLAGS = ["--cluster=" + CLUSTER, "--cluster-user=fixture"]


class Rac:
    def __init__(self):
        self.servers = {
            uid: dict(server=uid, enabled="yes", status="active")
            for uid in (TARGET, PEER)
        }
        self.target = {"process": P, "connections": "0", "host": "same"}
        self.peer = {
            "process": Q,
            "connections": "1",
            "host": "same",
            "running": "yes",
            "turned-on": "yes",
            "pid": "5321",
        }
        self.conn = {
            "connection": C,
            "process": Q,
            "application": "1CV8",
            "host": "private",
        }
        self.session = {
            "session": S,
            "process": Q,
            "connection": C,
            "user-name": "private",
        }
        self.data = {
            "process": [self.target, self.peer],
            TARGET: [self.target],
            PEER: [self.peer],
            "connection": [self.conn],
            "session": [self.session],
        }
        self.calls = Counter()
        self.changed = {}

    def run(self, args):
        kind, action, *options = args
        assert action == "list" and kind in ("process", "connection", "session")
        assert options[: len(FLAGS)] == FLAGS
        key = kind
        if options != FLAGS:
            assert kind == "process" and len(options) == len(FLAGS) + 1
            key = options[-1].removeprefix("--server=")
            assert key in self.servers
        self.calls[key] += 1
        data = (
            self.changed[key]
            if self.calls[key] > 1 and key in self.changed
            else self.data[key]
        )
        return "\n\n".join(
            "\n".join(f"{k}: {v}" for k, v in row.items()) for row in data
        )

    def snapshot(self):
        from saltext.onec.clients.workload import snapshot

        return snapshot(self, FLAGS.copy(), TARGET, self.servers)


def test_legacy_roster_partitions_by_uuid_not_host():
    rac = Rac()
    assert rac.snapshot() == dict(
        server=TARGET,
        processes=1,
        connections=0,
        internal_connections=0,
        sessions=0,
        unknown=0,
        idle=True,
    )
    assert rac.calls[TARGET] and rac.calls[PEER]


def on_target(rac):
    rac.peer["connections"] = "0"
    rac.target["connections"] = "1"
    rac.conn["process"] = rac.session["process"] = P


def test_active_by_connection_without_session_process():
    rac = Rac()
    on_target(rac)
    del rac.session["process"]
    assert rac.snapshot() == dict(
        server=TARGET,
        processes=1,
        connections=1,
        internal_connections=0,
        sessions=1,
        unknown=0,
        idle=False,
    )


@pytest.mark.parametrize(
    "override",
    [
        {},
        {"blocked-by-ls": "1"},
        {"conn-id": "1"},
        {"application": "RAS"},
        {"infobase": OTHER},
        {"session-number": "1"},
    ],
)
def test_only_strict_agent_call_is_internal(override):
    rac = Rac()
    on_target(rac)
    rac.data["session"] = []
    rac.conn.update(
        {
            "application": "AgentStandardCall",
            "infobase": NIL,
            "conn-id": "0",
            "session-number": "0",
            "blocked-by-ls": "0",
        }
    )
    rac.conn.update(override)
    result = rac.snapshot()
    assert result["idle"] is (not override)
    assert result["internal_connections"] == int(not override)
    assert result["connections"] == int(bool(override))


@pytest.mark.parametrize("ref", [None, NIL, ""])
def test_unknown_suspended_session_blocks(ref):
    rac = Rac()
    rac.session.clear()
    rac.session.update(session=S, hibernate="yes")
    if ref is not None:
        rac.session.update(process=ref, connection=ref)
    result = rac.snapshot()
    assert result["unknown"] == 1 and not result["idle"]


@pytest.mark.parametrize(
    "item,update",
    [
        ("conn", {"server": TARGET}),
        ("session", {"server": TARGET}),
        ("session", {"process": P}),
        ("session", {"connection": OTHER}),
        ("conn", {"session": OTHER}),
        ("conn", {"conn-id": "-1"}),
        ("session", {"session-id": "-1"}),
        ("session", {"cluster": OTHER}),
        ("session", {"app-id": "RAS"}),
        ("conn", {"blocked-by-ls": "-1"}),
        ("conn", {"blocked-by-ls": ""}),
        ("peer", {"cluster": OTHER}),
        ("conn", {"cluster": OTHER}),
        ("peer", {"connections": "-1"}),
        ("target", {"connections": "1"}),
        ("target", {"sessions": "1"}),
        ("conn", {"process": OTHER}),
        ("peer", {"server": TARGET}),
    ],
)
def test_reject_mismatch(item, update):
    rac = Rac()
    getattr(rac, item).update(update)
    with pytest.raises(SettingsError) as error:
        rac.snapshot()
    assert "private" not in str(error.value)


def test_conflicting_session_metadata():
    rac = Rac()
    rac.session["session-id"] = "5"
    rac.conn["session-number"] = "6"
    with pytest.raises(SettingsError):
        rac.snapshot()


@pytest.mark.parametrize("legacy", [True, False])
def test_empty_target_needs_confirmed_peer(legacy):
    rac = Rac()
    rac.data[TARGET] = []
    rac.data["process"] = [rac.peer]
    if not legacy:
        rac.peer["server"] = PEER
    result = rac.snapshot()
    assert result["processes"] == 0 and result["idle"]
    assert rac.calls[TARGET] >= 2


@pytest.mark.parametrize(
    "failure",
    [
        "empty",
        "unhealthy",
        "stopped",
        "disabled",
        "orphan",
        "duplicate",
        "filter",
        "sessions",
    ],
)
def test_no_proof_of_partition_or_health(failure):
    rac = Rac()
    rac.data[TARGET] = []
    rac.data["process"] = [rac.peer]
    if failure == "empty":
        rac.data = {k: [] for k in rac.data}
    elif failure == "unhealthy":
        rac.servers[PEER]["status"] = "unavailable"
    elif failure == "stopped":
        rac.peer["running"] = "no"
    elif failure == "disabled":
        rac.servers[PEER]["enabled"] = "no"
    elif failure == "orphan":
        rac.data[PEER] = []
    elif failure == "duplicate":
        rac.data[TARGET] = [rac.peer]
    elif failure == "filter":
        rac.data[TARGET] = [rac.target]
    else:
        rac.data[PEER] = [dict(rac.peer, sessions="100")]
    with pytest.raises(SettingsError):
        rac.snapshot()


@pytest.mark.parametrize(
    "kind,field,value",
    [
        ("process", "pid", "10"),
        ("process", "connections", "1"),
        (TARGET, "process", OTHER),
        (PEER, "server", TARGET),
        ("connection", "connection", OTHER),
        ("connection", "conn-id", "1"),
        ("connection", "application", "RAS"),
        ("session", "session", OTHER),
        ("session", "process", P),
    ],
)
def test_repeated_read_drift(kind, field, value):
    rac = Rac()
    rac.changed[kind] = deepcopy(rac.data[kind])
    rac.changed[kind][0][field] = value
    with pytest.raises(SettingsError):
        rac.snapshot()


def test_volatile_metrics_and_order_do_not_affect_stability():
    rac = Rac()
    rac.changed["process"] = [rac.peer, dict(rac.target, capacity="100")]
    rac.changed["session"] = [dict(rac.session, **{"last-active-at": "later"})]
    assert rac.snapshot()["idle"]


def test_server_inventory_scope():
    rac = Rac()
    rac.servers[PEER]["cluster"] = OTHER
    with pytest.raises(SettingsError):
        rac.snapshot()


@pytest.mark.parametrize("field,value", [("infobase", OTHER), ("session-number", "2")])
def test_reverse_link_checks_metadata(field, value):
    rac = Rac()
    del rac.session["connection"]
    rac.session.update({"infobase": NIL, "session-id": "1"})
    rac.conn.update(session=S)
    rac.conn[field] = value
    with pytest.raises(SettingsError):
        rac.snapshot()


def test_peer_binding_must_be_unambiguous():
    rac = Rac()
    del rac.session["connection"]
    rac.conn["session"] = S
    rac.data["connection"].append(dict(rac.conn, connection=OTHER))
    rac.peer["connections"] = "2"
    with pytest.raises(SettingsError):
        rac.snapshot()


def test_process_only_session_counts_without_connections():
    rac = Rac()
    del rac.session["connection"]
    rac.session["process"] = P
    result = rac.snapshot()
    assert result["sessions"] == 1 and result["connections"] == 0 and not result["idle"]


@pytest.mark.parametrize("missing", ["running", "turned-on", "pid"])
def test_empty_worker_requires_positive_process_evidence(missing):
    rac = Rac()
    rac.data[TARGET] = []
    rac.data["process"] = [rac.peer]
    rac.peer.update({"running": "yes", "turned-on": "yes", "pid": "5321"})
    del rac.peer[missing]
    with pytest.raises(SettingsError, match="healthy peer"):
        rac.snapshot()
