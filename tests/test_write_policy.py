"""Compare only private native snapshots; public changes must stay minimal."""

import pytest

from saltext.onec.clients import infobase, settings
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

C = "11111111-1111-1111-1111-111111111111"
S = "22222222-2222-2222-2222-222222222222"
B = "8.3.27.1559"


@pytest.fixture(autouse=True)
def linux_client(monkeypatch):
    from types import SimpleNamespace

    from saltext.onec.clients import plain_build, updates

    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="linux"))


class Lab:
    def __init__(self, mode="cluster"):
        self.mode = mode
        self.row = {
            "cluster": dict(
                cluster=C,
                name="First",
                host="local",
                port="1541",
                **{
                    "expiration-timeout": "60",
                    "lifetime-limit": "0",
                    "max-memory-size": "0",
                },
            ),
            "server": dict(
                server=S,
                **{
                    "agent-host": "local",
                    "agent-port": "1540",
                    "cluster-port": "1541",
                    "connections-limit": "256",
                    "infobases-limit": "8",
                },
            ),
            "infobase": dict(
                infobase=S,
                name="ERP",
                dbms="PostgreSQL",
                descr="Old",
                **{
                    "db-server": "db",
                    "db-name": "erp",
                    "db-user": "user",
                    "scheduled-jobs-deny": "off",
                    "sessions-deny": "off",
                    "permission-code": "private",
                },
            ),
        }[mode]
        self.calls = []
        self.writes = []
        self.build = [B, B]
        self.reads = 0
        self.mutate = lambda: None
        self.version = None
        self.error = VersionFlagUnsupported("RAC_VERSION_REQUIRED")
        self.ack = ""

    def auth(self, ref, scope="cluster"):
        return [] if ref is None else ["--" + scope + "-user=operator"]

    def run(self, args):
        self.calls.append(args)
        if args == ["--version"]:
            return self.build[0]
        if args == ["agent", "version"]:
            return self.build[1]
        assert args[0] == self.mode
        if args[1] == "summary":
            return f"infobase : {S}\nname : ERP\n"
        if args[1] == "info":
            if "--get-data-version" in args and self.error:
                raise self.error
            self.reads += 1
            self.mutate()
            row = dict(self.row)
            if self.version:
                row["data-version"] = self.version
            return "".join(f"{k} : {v}\n" for k, v in row.items())
        assert args[1] == "update"
        self.writes.append(args)
        for opt in args[2:]:
            key, val = opt[2:].split("=", 1)
            if key in self.row:
                self.row[key] = val
        if isinstance(self.ack, Exception):
            raise self.ack
        return self.ack


def change(c, policy="auto", test=False, **kw):
    return settings.cluster_managed(
        c,
        C,
        {"name": "Second", "expiration-timeout": 60},
        agent_auth="writer",
        write_policy=policy,
        test=test,
        **kw,
    )


@pytest.mark.parametrize("mode", ["cluster", "server", "infobase", "registration"])
@pytest.mark.parametrize("via_state", [False, True])
def test_baseline_without_policy(private_minion, monkeypatch, mode, via_state):
    from importlib import import_module

    resource = "infobase" if mode == "registration" else mode
    name = "onec_" + resource
    mod = import_module("saltext.onec.modules." + name)
    state = import_module("saltext.onec.states." + name)
    client = Lab(resource)
    monkeypatch.setattr(mod, "_client", lambda profile: client)
    fn = mod.ensure if mode == "registration" else mod.update
    managed = state.present if mode == "registration" else state.managed
    monkeypatch.setattr(state, "__salt__", {name + "." + fn.__name__: fn})
    kw = {
        "cluster": dict(settings={"name": "Next"}),
        "server": dict(settings={"connections_limit": 120}, server=S),
        "infobase": dict(descr="Next", infobase=S),
        "registration": dict(descr="Next", db_server="db", db_name="erp"),
    }[mode]

    def apply(test):
        if via_state:
            monkeypatch.setitem(state.__opts__, "test", test)
            result = managed("ERP", cluster=C, **kw)
            assert result["result"] is (None if test else True), result
            if result["changes"]:
                assert "unversioned" in result["comment"]
            return result["changes"]
        args = {"name": "ERP"} if resource == "infobase" else {}
        result = fn(cluster=C, test=test, **args, **kw)
        if result:
            assert result.pop("unversioned") is True
        return result

    plan = apply(True)
    assert plan and not client.writes
    assert apply(False) == plan
    assert apply(False) == {} and len(client.writes) == 1
    assert not any(arg.startswith("--data-version=") for arg in client.writes[0])


def test_minimal_plain_update_under_explicit_policy():
    c = Lab()
    plan = change(c, test=True)
    assert (
        plan == {"name": {"old": "First", "new": "Second"}, "unversioned": True}
        and not c.writes
    )
    c.calls.clear()
    assert change(c) == plan
    assert c.writes == [
        [
            "cluster",
            "update",
            "--cluster=" + C,
            "--agent-user=operator",
            "--name=Second",
        ]
    ]
    assert (
        sum(
            a[:2] == ["cluster", "info"] and "--get-data-version" not in a
            for a in c.calls
        )
        == 3
    )
    assert change(c) == {} and len(c.writes) == 1


@pytest.mark.parametrize("policy", [None, True, "", "force", "AUTO", [], "read_only"])
def test_refuse_before_io(policy):
    c = Lab()
    with pytest.raises(InvocationError, match="WRITE_POLICY"):
        change(c, policy)
    assert not c.calls


@pytest.mark.parametrize("side", [0, 1])
def test_mismatch(side):
    c = Lab()
    c.build[side] = "8.3.27.1560"

    def update(test):
        return settings.cluster_managed(c, C, {"name": "Second"}, test=test)

    assert update(True) == {
        "name": {"old": "First", "new": "Second"},
        "plan_only": True,
    }
    with pytest.raises(SettingsError, match="BUILD"):
        update(False)
    assert not c.writes


@pytest.mark.parametrize("when", [2, 3])
def test_peer_drift(when):
    c = Lab()
    c.mutate = lambda: c.row.update(port="1542") if c.reads == when else None
    with pytest.raises(
        (SettingsError, CommandError), match="CONFLICT" if when == 2 else "UNCONFIRMED"
    ):
        change(c)
    assert len(c.writes) == int(when == 3)


@pytest.mark.parametrize(
    "ack",
    [CommandError("RAC_TIMEOUT"), CommandError("RAC_FAILED"), "unexpected diagnostic"],
)
def test_never_credit_or_retry_uncertain_plain_write(ack):
    c = Lab()
    c.ack = ack
    with pytest.raises(CommandError, match="UNCONFIRMED"):
        change(c)
    assert len(c.writes) == 1 and c.reads == 3


@pytest.mark.parametrize(
    "why", ["malformed", "timeout", "expected", "strict", "read_only"]
)
def test_never_downgrade(why):
    c = Lab()
    if why == "malformed":
        c.error = None
    if why == "timeout":
        c.error = CommandError("RAC_TIMEOUT")
    if why == "read_only":
        assert change(c, "read_only", True)["plan_only"]
        return
    with pytest.raises((SettingsError, CommandError)):
        change(
            c,
            "strict" if why == "strict" else "auto",
            expected_data_version="aa" if why == "expected" else None,
        )
    assert len(c.calls) == 1 and not c.writes


def test_modern_path():
    c = Lab()
    c.error = None
    c.version = "ab"
    assert settings.cluster_managed(c, C, {"name": "Second"}, test=False) == {
        "name": {"old": "First", "new": "Second"}
    }
    assert "--data-version=ab" in c.writes[0] and ["--version"] not in c.calls


def test_unverified_field_blocks_the_whole_request():
    c = Lab()
    with pytest.raises(SettingsError, match="UNSUPPORTED"):
        settings.cluster_managed(
            c,
            C,
            {"name": "Second", "max-memory-size": 100},
            test=False,
            write_policy="auto",
        )
    assert not c.writes


def test_unknown_build_cannot_apply_even_a_partial_plan():
    c = Lab()
    c.build = ["8.5.1.1423"] * 2
    desired = {"name": "Second", "max-memory-size": 100}
    plan = settings.cluster_managed(c, C, desired, test=True)
    assert plan == {
        "name": {"old": "First", "new": "Second"},
        "max-memory-size": {"old": "0", "new": "100"},
        "plan_only": True,
    }
    with pytest.raises(SettingsError, match="RAC_UNSUPPORTED"):
        settings.cluster_managed(c, C, desired, test=False)
    assert not c.writes


def test_server_binding():
    c = Lab("server")
    c.row["cluster"] = S
    with pytest.raises(SettingsError):
        settings.server_managed(c, C, S, {"connections-limit": 250}, test=False)
    assert not c.writes
    c.row["cluster"] = C
    assert settings.server_managed(c, C, S, {"connections-limit": 250}, test=False)[
        "unversioned"
    ]
    assert c.writes == [
        [
            "server",
            "update",
            "--cluster=" + C,
            "--server=" + S,
            "--connections-limit=250",
        ]
    ]


@pytest.mark.parametrize("present", [True, False])
def test_ib_uses_full_snapshot_without_exposing_private_fields(present):
    c = Lab("infobase")

    def run(test):
        kw = dict(
            name="ERP",
            cluster=C,
            descr="Новая: ИБ",
            sessions_deny=False,
            test=test,
        )
        if present:
            return infobase.infobase_present(c, **kw, db_server="db", db_name="erp")
        return infobase.update(c, **kw, infobase=S)

    plan = run(True)
    assert (
        plan == {"descr": {"old": "Old", "new": "Новая: ИБ"}, "unversioned": True}
        and not c.writes
    )
    assert run(False) == plan and run(False) == {}
    assert c.writes == [
        ["infobase", "update", "--cluster=" + C, "--infobase=" + S, "--descr=Новая: ИБ"]
    ]


@pytest.mark.parametrize(
    "field,when",
    [
        ("db-name", 2),
        ("db-user", 3),
        ("permission-code", 2),
        ("permission-code", 3),
        ("infobase", 2),
    ],
)
def test_ib_binding_and_unexposed_drift(field, when):
    c = Lab("infobase")
    c.mutate = lambda: c.row.update({field: C}) if c.reads == when else None
    with pytest.raises(
        (CommandError, SettingsError), match="CONFLICT" if when == 2 else "UNCONFIRMED"
    ) as exc:
        infobase.update(
            c, "ERP", C, scheduled_jobs_deny=True, test=False, write_policy="auto"
        )
    assert "private" not in str(exc.value) and len(c.writes) == int(when == 3)


@pytest.mark.parametrize("dbms", [None, "MSSQLServer"])
def test_plain_ib_is_scoped_to_postgres(dbms):
    c = Lab("infobase")
    if dbms:
        c.row["dbms"] = dbms
    else:
        del c.row["db-server"]
    with pytest.raises(SettingsError):
        infobase.update(c, "ERP", C, descr="New", test=False, write_policy="auto")
    assert not c.writes


@pytest.mark.parametrize("present", [True, False])
def test_ib_read_only_no_mutation(present):
    c = Lab("infobase")
    kw = dict(name="ERP", cluster=C, descr="X", test=False, write_policy="read_only")
    with pytest.raises(InvocationError, match="WRITE_POLICY"):
        if present:
            infobase.infobase_present(
                c, **kw, db_server="db", db_name="erp", create_database=True
            )
        else:
            infobase.update(c, **kw)
    assert not c.calls


@pytest.mark.parametrize("mode", ["cluster", "server", "infobase"])
def test_loader_policy_routing(private_minion, monkeypatch, mode):
    from importlib import import_module

    name = "onec_" + mode
    mod = import_module("saltext.onec.modules." + name)
    state = import_module("saltext.onec.states." + name)
    client = Lab(mode)
    monkeypatch.setattr(mod, "_client", lambda profile: client)
    monkeypatch.setattr(state, "__salt__", {name + ".update": mod.update})

    def apply(policy, test):
        monkeypatch.setitem(state.__opts__, "test", test)
        kw = {
            "cluster": dict(settings={"name": "New"}),
            "server": dict(settings={"connections_limit": 120}, server=S),
            "infobase": dict(infobase=S, descr="New"),
        }[mode]
        return state.managed("ERP", cluster=C, write_policy=policy, **kw)

    assert apply("strict", True)["result"] is None
    assert apply("strict", False)["result"] is False
    assert apply("read_only", False)["result"] is False
    assert not client.writes
    plan = apply("auto", True)
    assert plan["result"] is None and not client.writes
    assert "unversioned" in plan["comment"] and "unversioned" not in plan["changes"]
    done = apply("auto", False)
    assert (
        done["result"] is True
        and done["changes"] == plan["changes"]
        and "unversioned" in done["comment"]
    )
    repeat = apply("auto", False)
    assert (
        repeat["result"] is True and repeat["changes"] == {} and len(client.writes) == 1
    )


def test_no_plain_readback_after_versioned_write():
    c = Lab()
    c.error = None
    c.version = "aa"

    def reject_later():
        c.error = VersionFlagUnsupported("RAC_VERSION_REQUIRED")

    c.mutate = reject_later
    run = c.run

    def no_version_on_plain(args):
        if c.writes and "--get-data-version" not in args:
            c.version = None
        return run(args)

    c.run = no_version_on_plain
    with pytest.raises(VersionFlagUnsupported):
        change(c)
    assert len(c.writes) == 1 and len(c.calls) == 3


@pytest.mark.parametrize("mode", ["cluster", "server", "infobase"])
def test_read_only_denied_before_state_discovery_and_lock(
    private_minion, monkeypatch, mode
):
    from importlib import import_module
    from pathlib import Path

    state = import_module("saltext.onec.states.onec_" + mode)
    monkeypatch.setitem(state.__opts__, "test", False)
    monkeypatch.setattr(
        state,
        "__salt__",
        {"onec_cluster.list": lambda **kw: pytest.fail("unexpected discovery")},
    )
    kw = {
        "cluster": dict(settings={"name": "New"}),
        "server": dict(settings={"connections_limit": 120}, server=S),
        "infobase": dict(infobase=S, descr="New"),
    }[mode]
    result = state.managed("ERP", write_policy="read_only", **kw)
    assert (
        result["result"] is False
        and not result["changes"]
        and "WRITE_POLICY" in result["comment"]
    )
    assert not (Path(private_minion) / "onec-writer.lock").exists()


def test_read_only_denied_before_execution_writer_lock(private_minion):
    from pathlib import Path

    from saltext.onec.modules import onec_infobase

    with pytest.raises(InvocationError, match="WRITE_POLICY"):
        onec_infobase.ensure(
            "ERP", C, "db", "erp", write_policy="read_only", test=False
        )
    assert not (Path(private_minion) / "onec-writer.lock").exists()


def test_access_denied_not_collapsed_into_generic_uncertainty():
    c = Lab()
    c.ack = SettingsError("RAC_ACCESS_DENIED: secret")
    with pytest.raises(CommandError, match="RAC_ACCESS_DENIED") as exc:
        change(c)
    assert len(c.writes) == 1 and "secret" not in str(exc.value)


@pytest.mark.parametrize("when", [1, 2, 3])
def test_plain_detail_cannot_grow_version_or_silently_disappear(when):
    c = Lab()
    raw = c.run

    def issue(args):
        reply = raw(args)
        if args[:2] == ["cluster", "info"] and c.reads == when:
            return reply + "data-version : aa\n"
        return reply

    c.run = issue
    with pytest.raises((SettingsError, CommandError)):
        change(c)
    assert len(c.writes) == int(when == 3)


def test_linux_build_disabled_on_windows(monkeypatch):
    from types import SimpleNamespace

    from saltext.onec.clients import plain_build, updates

    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32"))
    c = Lab()
    assert settings.cluster_managed(c, C, {"name": "Second"}, test=True)["plan_only"]
    with pytest.raises(SettingsError, match="RAC_BUILD"):
        change(c)
    assert not c.writes


@pytest.mark.parametrize(
    "host,port", [("", "1541"), ("local", "0"), ("local", "65536"), ("local", "+1")]
)
def test_incomplete_endpoint(host, port):
    c = Lab()
    c.row.update(host=host, port=port)
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        change(c)
    assert not c.writes


def test_manual_token_never_lost_for_ib():
    c = Lab("infobase")
    with pytest.raises(VersionFlagUnsupported):
        infobase.update(
            c,
            "ERP",
            C,
            descr="New",
            expected_data_version="ab",
            test=False,
        )
    assert c.reads == 0 and not c.writes


def test_local_version_never_receives_remote_address(monkeypatch):
    from types import SimpleNamespace

    from saltext.onec.clients import rac

    conn = SimpleNamespace(ras="fixture.invalid:2545")
    seen = []
    monkeypatch.setattr(rac, "connection", lambda *_: conn)
    monkeypatch.setattr(
        rac, "run", lambda ctx, tool, args: seen.append((ctx, tool, args))
    )
    c = rac.RacClient({}, {})
    c.run(["--version"])
    c.run(["agent", "version"])
    assert seen == [
        (conn, "rac", ["--version"]),
        (conn, "rac", ["agent", "version", conn.ras]),
    ]


@pytest.mark.parametrize("version", [None, "aa"])
@pytest.mark.parametrize("limit", [256, 257])
def test_contradictory_server_scope_is_never_converged(version, limit):
    c = Lab("server")
    c.row["cluster"] = S
    if version:
        c.version = version
        c.error = None
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        settings.server_managed(
            c, C, S, {"connections-limit": limit}, test=False, write_policy="auto"
        )
    assert not c.writes


@pytest.mark.parametrize("port", [None, "invalid", "65536"])
def test_plain_server_requires_cluster_port(port):
    c = Lab("server")
    if port is None:
        del c.row["cluster-port"]
    else:
        c.row["cluster-port"] = port
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        settings.server_managed(
            c, C, S, {"connections-limit": 250}, test=False, write_policy="auto"
        )
    assert not c.writes


@pytest.mark.parametrize(
    "host,field,value,test,limit",
    [
        ("LoCaL", "agent-host", "other", False, 120),
        (None, "agent-port", "1640", False, 120),
        (None, "agent-host", "other", True, 120),
        (None, "agent-port", "1640", False, 256),
        (None, "agent-host", None, False, 256),
        (None, "agent-port", None, True, 256),
        (None, "agent-port", "+1540", False, 256),
    ],
)
def test_managed_checks_selected_endpoint_before_diff(
    private_minion, monkeypatch, host, field, value, test, limit
):
    from unittest.mock import Mock

    from saltext.onec.modules import onec_server
    from saltext.onec.states import onec_server as state

    c = Lab("server")
    if value is None:
        del c.row[field]
    else:
        c.row[field] = value
    listing = Mock(return_value=[dict(server=S, agent_host="LOCAL", agent_port="1540")])
    monkeypatch.setattr(onec_server, "_client", lambda profile: c)
    monkeypatch.setitem(state.__opts__, "test", test)
    monkeypatch.setattr(
        state,
        "__salt__",
        {"onec_server.list": listing, "onec_server.update": onec_server.update},
    )
    ret = state.managed(
        "job" if host else "LoCaL",
        {"connections_limit": limit},
        cluster=C,
        agent_host=host,
        agent_port=1540,
        write_policy="auto",
    )
    listing.assert_called_once()
    assert not c.writes and c.reads == 1
    assert ret["result"] is False and not ret["changes"]
    assert "RAC_IDENTITY_CONFLICT" in ret["comment"]


@pytest.mark.parametrize(
    "host,port",
    [
        (None, 1540),
        ("local", None),
        (1, 1540),
        ("", 1540),
        ("local", True),
        ("local", "1540"),
        ("local", 0),
        ("local", 65536),
    ],
)
def test_invalid_expected_server_endpoint(host, port):
    c = Lab("server")
    with pytest.raises(InvocationError):
        settings.server_managed(
            c,
            C,
            S,
            {"connections-limit": 256},
            expected_agent_host=host,
            expected_agent_port=port,
        )
    assert not c.calls


@pytest.mark.parametrize("drift", [False, True])
def test_versioned_server_checks_endpoint_on_readback(drift):
    c = Lab("server")
    c.version = "aa"
    c.error = None
    c.row["agent-port"] = "01540"

    def move():
        if drift and c.writes:
            c.row["agent-host"] = "other"

    c.mutate = move

    def update():
        return settings.server_managed(
            c,
            C,
            S,
            {"connections-limit": 120},
            test=False,
            expected_agent_host="LOCAL",
            expected_agent_port=1540,
        )

    if drift:
        with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
            update()
    else:
        assert update() == {"connections-limit": {"old": "256", "new": "120"}}
    assert c.reads == 2 and len(c.writes) == 1
