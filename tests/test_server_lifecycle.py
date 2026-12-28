"""Synthetic RAC only: every unplanned operation is a test failure."""

import pytest

from saltext.onec.clients import servers
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

CLUSTER = "10000000-0000-0000-0000-000000000001"
MAIN = "20000000-0000-0000-0000-000000000001"
WORKER = "20000000-0000-0000-0000-000000000002"
OTHER = "20000000-0000-0000-0000-000000000003"
PROCESS = "30000000-0000-0000-0000-000000000001"
FLAGS = ["--cluster=" + CLUSTER, "--cluster-user=operator"]
TARGET = "--server=" + WORKER
AGENT = ("worker.lab", 1640, "1660:1691")


def row(
    uid=WORKER,
    host="worker.lab",
    port=1640,
    role="normal",
    enabled="yes",
    status="active",
):
    return (
        f"server : {uid}\nagent-host : {host}\nagent-port : {port}\n"
        f"port-range : 1660:1691\nusing : {role}\nenabled : {enabled}\n"
        f'status : {status}\nname : "Узел 2"\nconnections-limit : 12\n\n'
    )


BASE = row(MAIN, "main.lab", 1540, "main")


class Client:
    def __init__(self, before=BASE, after=None, reply=""):
        self.before = before
        self.after = after
        self.reply = reply
        self.writes = []
        self.reads = []
        self.inventory = {
            "process": f"process : {PROCESS}\nserver : {WORKER}\nconnections : 0"
        }

    def auth(self, ref, scope="cluster"):
        assert scope == "cluster" and ref == "operator"
        return FLAGS[1:]

    def run(self, args):
        mode, action, *options = args
        assert options[:2] == FLAGS
        if action == "list":
            self.reads.append(args)
            if mode == "server":
                assert options == FLAGS
                value = self.after if self.writes else self.before
            else:
                assert mode in ("process", "session", "connection")
                value = self.inventory.get(mode, "")
        else:
            assert mode == "server" and not self.writes
            self.writes.append(args)
            value = self.reply
        if isinstance(value, Exception):
            raise value
        assert isinstance(value, str)
        return value


def test_create_then_match_without_update():
    client = Client(BASE, BASE + row(host="WORKER.lab"), "server : " + WORKER)
    settings = {"name": "Узел 2", "connections_limit": 12}
    plan = servers.present(client, CLUSTER, *AGENT, auth="operator", settings=settings)
    assert plan and not client.writes
    change = servers.present(client, CLUSTER, *AGENT, "operator", settings, False)
    assert change["server"]["new"]["server"] == WORKER
    assert client.writes == [
        [
            "server",
            "insert",
            *FLAGS,
            "--agent-host=worker.lab",
            "--agent-port=1640",
            "--port-range=1660:1691",
            "--using=normal",
            "--name=Узел 2",
            "--connections-limit=12",
        ]
    ]
    assert servers.present(client, CLUSTER, *AGENT, "operator", settings, False) == {}


@pytest.mark.parametrize(
    "host,port,span",
    [
        ("--host", 1640, "1660:1691"),
        ("a b", 1640, "1660:1691"),
        ("a", True, "1660:1691"),
        ("a", 65536, "1660:1691"),
        ("a", "1640", "1660:1691"),
        ("a", 1640, "0:1"),
        ("a", 1640, "1:65536"),
        ("a", 1640, "1680:1660"),
        ("a", 1640, "1640:1691"),
        ("a", 1640, None),
    ],
)
def test_invalid_endpoint(host, port, span):
    client = Client()
    with pytest.raises(InvocationError):
        servers.present(client, CLUSTER, host, port, span, auth="operator", test=False)
    assert not client.reads and not client.writes


@pytest.mark.parametrize(
    "settings",
    [
        {"using": "main"},
        {"enabled": True},
        {"name": "bad\ninput"},
        {"cluster_pwd": "unsafe"},
        {"connections_limit": False},
        {"connections_limit": 12, "connections-limit": 12},
    ],
)
def test_bad_options(settings):
    client = Client()
    with pytest.raises(InvocationError):
        servers.present(client, CLUSTER, *AGENT, "operator", settings, False)
    assert not client.reads and not client.writes


@pytest.mark.parametrize(
    "inventory",
    [
        "",
        BASE + row() + row(OTHER, host="WORKER.lab"),
        BASE + row(port="01640"),
        BASE + row(role="unknown"),
        BASE + row(enabled=""),
        BASE + row(status=""),
        BASE + row().replace("port-range : 1660:1691\n", ""),
        BASE + row().replace("1660:1691", "1700:1720"),
    ],
)
def test_conflicting_or_ambiguous_inventory(inventory):
    client = Client(inventory)
    with pytest.raises(SettingsError):
        servers.present(client, CLUSTER, *AGENT, "operator", test=False)
    assert not client.writes


def test_existing_main_not_demoted():
    client = Client(BASE)
    assert (
        servers.present(
            client, CLUSTER, "main.lab", 1540, AGENT[2], "operator", test=False
        )
        == {}
    )
    assert not client.writes


@pytest.mark.parametrize(
    "after,reply",
    [
        (BASE, ""),
        (BASE + row(), "server : " + OTHER),
        (BASE + row(), "bad reply"),
        (BASE + row(role="main"), ""),
        (BASE + row(status="unavailable"), ""),
        (BASE + row() + row(OTHER), ""),
        (CommandError("offline"), ""),
    ],
)
def test_create_not_confirmed(after, reply, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    client = Client(BASE, after, reply)
    with pytest.raises(CommandError):
        servers.present(client, CLUSTER, *AGENT, "operator", test=False)
    expected_reads = 5 if after == BASE + row(status="unavailable") else 2
    assert len(client.writes) == 1 and len(client.reads) == expected_reads


@pytest.mark.parametrize(
    "action,old,new", [("enable", "no", "yes"), ("disable", "yes", "no")]
)
def test_toggle_once_and_repeat(action, old, new):
    op = servers.enabled if action == "enable" else servers.disabled
    client = Client(BASE + row(enabled=old), BASE + row(enabled=new))
    client.inventory["process"] = (
        f"process : {PROCESS}\nserver : {WORKER}\nconnections : 0\n"
    )
    change = {"enabled": {"old": old, "new": new}}
    assert op(client, CLUSTER, WORKER, "operator") == change
    assert not client.writes
    assert op(client, CLUSTER, WORKER, "operator", False) == change
    assert client.writes == [["server", action, *FLAGS, TARGET]]
    if action == "disable":
        assert ["process", "list", *FLAGS, TARGET] in client.reads
    assert op(client, CLUSTER, WORKER, "operator", False) == {}


@pytest.mark.parametrize("old,new", [("yes", "no"), ("no", "yes")])
@pytest.mark.parametrize(
    "override", [{"uid": OTHER}, {"host": "other.lab"}, {"role": "main"}]
)
def test_toggle_not_verified_by_wrong_identity_or_role(old, new, override):
    client = Client(BASE + row(enabled=old), BASE + row(enabled=new, **override))
    op = servers.enabled if new == "yes" else servers.disabled
    with pytest.raises(CommandError):
        op(client, CLUSTER, WORKER, "operator", False)
    assert len(client.writes) == 1


@pytest.mark.parametrize(
    "mode,payload",
    [
        ("process", f"process : {PROCESS}\nconnections : 1"),
        ("process", f"process : {PROCESS}"),
        ("process", CommandError("offline")),
        ("connection", f"connection : {OTHER}\nprocess : {PROCESS}"),
        ("session", f"session : {OTHER}\napp-id : BackgroundJob"),
        ("session", "truncated"),
    ],
)
def test_disable_refuses_load_or_uncertainty(mode, payload):
    client = Client(BASE + row())
    client.inventory[mode] = payload
    with pytest.raises((SettingsError, CommandError)):
        servers.disabled(client, CLUSTER, WORKER, "operator", False)
    assert not client.writes


@pytest.mark.parametrize(
    "before,uid",
    [
        (BASE + row(), MAIN),
        (row(), WORKER),
        (BASE, WORKER),
        (BASE + row(status="unavailable"), WORKER),
        (BASE.replace("enabled : yes", "enabled : no") + row(), WORKER),
        (BASE.replace("status : active", "status : unknown") + row(), WORKER),
    ],
)
def test_disable_protected(before, uid):
    client = Client(before)
    with pytest.raises(SettingsError):
        servers.disabled(client, CLUSTER, uid, "operator", False)
    assert not client.writes


@pytest.mark.parametrize("confirm", [None, True, "worker.lab", MAIN, "", "  " + WORKER])
def test_absent_requires_exact_uuid_even_in_plan(confirm):
    client = Client()
    with pytest.raises(InvocationError):
        servers.absent(client, CLUSTER, WORKER, confirm, "operator")
    assert not client.reads and not client.writes


@pytest.mark.parametrize(
    "field,bad",
    [
        ("cluster", "name"),
        ("server", "worker.lab"),
        ("server", "00000000-0000-0000-0000-000000000000"),
        ("test", 0),
        ("test", "False"),
        ("test", None),
    ],
)
def test_invalid_target_or_test_mode(field, bad):
    client = Client()
    args = {"cluster": CLUSTER, "server": WORKER, "auth": "operator", "test": False}
    args[field] = bad
    with pytest.raises(InvocationError):
        servers.absent(client, **args, confirm=args["server"])
    assert not client.reads and not client.writes


def test_absent_plan_apply_noop_with_timeout_reconciliation():
    client = Client(BASE + row(enabled="no"), BASE, CommandError("timeout"))
    plan = servers.absent(client, CLUSTER, WORKER, WORKER, "operator")
    assert plan and not client.writes
    change = servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert change == {**plan, "reconciled_after_error": True}
    assert client.writes == [["server", "remove", *FLAGS, TARGET]]
    assert servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False) == {}


@pytest.mark.parametrize(
    "before,uid",
    [
        (BASE + row(), MAIN),
        (row(), WORKER),
        (BASE + row(status="inactive"), WORKER),
        (BASE + row(enabled="no", status="unknown"), WORKER),
    ],
)
def test_absent_protected(before, uid):
    client = Client(before)
    with pytest.raises(SettingsError):
        servers.absent(client, CLUSTER, uid, uid, "operator", False)
    assert not client.writes


def test_absent_refuses_active_sessions_without_draining():
    client = Client(BASE + row(enabled="no"))
    client.inventory["session"] = "session : " + OTHER
    with pytest.raises(SettingsError):
        servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert not client.writes


@pytest.mark.parametrize(
    "after", ["", BASE + row(), BASE + row(OTHER), row(OTHER), CommandError("unknown")]
)
def test_remove_not_confirmed(after):
    client = Client(BASE + row(enabled="no"), after)
    with pytest.raises(CommandError):
        servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert len(client.writes) == 1


@pytest.mark.parametrize("op", ["disabled", "absent"])
def test_recheck_before_destructive_write(op):
    class RacingClient(Client):
        def run(self, args):
            if self.reads and args[:2] == ["server", "list"]:
                self.before = BASE + row(role="main")
            return super().run(args)

    client = RacingClient(BASE + row())
    kwargs = {"confirm": WORKER} if op == "absent" else {}
    with pytest.raises(SettingsError, match="changed"):
        getattr(servers, op)(
            client, CLUSTER, WORKER, auth="operator", test=False, **kwargs
        )
    assert not client.writes


@pytest.mark.parametrize("op", ["present", "disabled", "absent"])
def test_do_not_confirm_when_main_role_changes(op):
    replacement = row(MAIN, "main.lab", 1540, "normal")
    client = Client(BASE + row(), replacement)
    with pytest.raises(CommandError):
        if op == "present":
            client.before = BASE
            client.after += row()
            servers.present(client, CLUSTER, *AGENT, "operator", test=False)
        elif op == "disabled":
            client.after += row(enabled="no")
            servers.disabled(client, CLUSTER, WORKER, "operator", False)
        else:
            servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert len(client.writes) == 1


def test_ambiguous_creation_reconciles_exactly_once():
    client = Client(BASE, BASE + row(), CommandError("timeout"))
    result = servers.present(client, CLUSTER, *AGENT, "operator", test=False)
    assert (
        result["reconciled_after_error"] and result["server"]["new"]["server"] == WORKER
    )
    assert len(client.writes) == 1


def test_ambiguous_toggle_unconfirmed():
    client = Client(BASE + row(), BASE + row(), CommandError("timeout"))
    with pytest.raises(CommandError):
        servers.disabled(client, CLUSTER, WORKER, "operator", False)
    assert len(client.writes) == 1


def test_no_reinsert_or_false_success_after_failed_registration():
    client = Client(BASE + row(status="unavailable"))
    with pytest.raises(SettingsError):
        servers.present(client, CLUSTER, *AGENT, "operator", test=False)
    assert not client.writes


def test_existing_settings_conflict_is_not_an_update():
    client = Client(BASE + row())
    with pytest.raises(SettingsError):
        servers.present(
            client, CLUSTER, *AGENT, "operator", {"connections_limit": 21}, False
        )
    assert not client.writes


def test_same_host_other_port_is_another_agent():
    base = BASE.replace("1660:1691", "1560:1591")
    client = Client(base, base + row(host="main.lab"))
    change = servers.present(
        client, CLUSTER, "main.lab", 1640, AGENT[2], "operator", test=False
    )
    assert change["server"]["new"]["server"] == WORKER


@pytest.mark.parametrize(
    "process",
    [
        "00000000-0000-0000-0000-000000000000",
        PROCESS + "\nserver : " + MAIN,
    ],
)
def test_untrusted_process_inventory(process):
    client = Client(BASE + row())
    client.inventory["process"] = "process : " + process + "\nconnections : 0"
    with pytest.raises(SettingsError):
        servers.disabled(client, CLUSTER, WORKER, "operator", False)
    assert not client.writes


@pytest.mark.parametrize(
    "port,span",
    [
        (1640, "1691:1698"),
        (1660, "1800:1900"),
        (1640, "1500:1590"),
    ],
)
def test_same_host_overlapping_agent_or_worker_ports(port, span):
    client = Client(BASE)
    with pytest.raises(SettingsError):
        servers.present(client, CLUSTER, "MAIN.lab", port, span, "operator", test=False)
    assert not client.writes


@pytest.mark.parametrize("host", ["123.45.0.999", "127.0.0.01", "127.1"])
def test_ambiguous_ip_address(host):
    client = Client(BASE)
    with pytest.raises(InvocationError):
        servers.present(
            client, CLUSTER, host, AGENT[1], AGENT[2], "operator", test=False
        )
    assert not client.reads and not client.writes


def test_direct_remove_is_a_single_explicit_write():
    client = Client(BASE + row(), BASE)
    result = servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert result == {"server": {"old": WORKER, "new": None}}
    assert client.writes == [["server", "remove", *FLAGS, TARGET]]
    assert client.reads[-1] == ["server", "list", *FLAGS]


def test_absent_does_not_follow_reused_endpoint():
    client = Client(BASE + row(OTHER))
    assert servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False) == {}
    assert not client.writes


def test_preflight_access_denied():
    client = Client(CommandError("access denied"))
    with pytest.raises(CommandError):
        servers.absent(client, CLUSTER, WORKER, WORKER, "operator", False)
    assert not client.writes


def test_corp_refusal_preserved_after_readback():
    from saltext.onec.utils.transport import _failure

    err = _failure(
        "rac",
        "Использование этих функций возможно только для лицензий на платформу уровня КОРП. private",
    )
    client = Client(BASE + row(), BASE + row(), err)
    with pytest.raises(CommandError, match="RAC_LICENSE_REQUIRED") as exc:
        servers.disabled(client, CLUSTER, WORKER, "operator", False)
    assert "private" not in str(exc.value)
    assert len(client.writes) == 1 and client.reads[-1][:2] == ["server", "list"]


def test_registration_waits_for_same_uuid_only(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    client = Client(BASE, BASE + row(status="unavailable"), "server : " + WORKER)
    run = client.run

    def transition(args):
        output = run(args)
        if client.writes and args[:2] == ["server", "list"]:
            client.after = BASE + row()
        return output

    client.run = transition
    result = servers.present(client, CLUSTER, *AGENT, "operator", test=False)
    assert result["server"]["new"]["server"] == WORKER and len(client.writes) == 1


@pytest.mark.parametrize(
    "app,count,ok",
    [
        ("AgentStandardCall", 1, True),
        ("AgentStandardCall", 2, False),
        ("AgentStandardCall", 0, False),
        ("JobScheduler", 1, False),
        ("1CV8", 1, False),
    ],
)
def test_guard_internal_calls_only(app, count, ok):
    client = Client(BASE + row())
    client.inventory["process"] = (
        f"process : {PROCESS}\nserver : {WORKER}\nconnections : {count}"
    )
    client.inventory["connection"] = (
        f"connection : {OTHER}\nprocess : {PROCESS}\nsession-number : 0\nconn-id : 0\napplication : {app}\ninfobase : 00000000-0000-0000-0000-000000000000\nblocked-by-ls : 0"
    )
    if ok:
        assert servers.disabled(client, CLUSTER, WORKER, "operator")
    else:
        with pytest.raises(SettingsError):
            servers.disabled(client, CLUSTER, WORKER, "operator")
    assert not client.writes
