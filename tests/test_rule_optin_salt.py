"""Legacy TNF through Salt states, execution modules and RAC, without a subprocess."""

import os
import sys

import pytest

from saltext.onec.modules import onec_cluster, onec_server
from saltext.onec.modules import onec_rule as api
from saltext.onec.states import onec_rule as state
from saltext.onec.utils import discovery, transport

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
A = "abcdef01-1234-4321-8123-123456789ab1"
B = "abcdef01-1234-4321-8123-123456789ab2"
NEW = "abcdef01-1234-4321-8123-123456789ab3"
BUILD = "8.5.1.1423"
CONNECTION = {"ras": "fixture.invalid:2545", "timeout": 17, "encoding": "utf-8"}
LICENSE = dict(object_type="LicenseService", rule_type="always", priority=7)
WILDCARD = dict(object_type="", rule_type="never", priority=3)
OTHER = dict(WILDCARD, infobase_name="База", application_ext="WebClient")


def spec(rule):
    return {
        "infobase_name": "",
        "application_ext": "",
        **rule,
        "priority": str(rule["priority"]),
    }


class LegacyRac:
    def __init__(self, build):
        self.build = build
        self.rows = []
        self.writes = []
        self.probes = set()
        self.connections = []
        self.needs_readback = False

    def capture(self, argv, conn, tag):
        assert tag == "RAC" and argv[0] == str(conn.binary("rac"))
        assert conn.ras == CONNECTION["ras"] and conn.timeout == CONNECTION["timeout"]
        self.connections.append(conn)
        args = argv[1:]
        if args[0] == "--version":
            assert args == ["--version"]
        else:
            assert args[-1] == conn.ras
            args = args[:-1]
        if args == [
            "rule",
            "list",
            "--cluster=" + C,
            "--server=" + S,
            "--get-data-version",
        ]:
            self.probes.add("unsupported")
            rc = 1 if self.build == BUILD else 255
            return rc, b"", "Ошибка разбора параметра: --get-data-version\r\n".encode()
        return 0, self.reply(args).encode(), b""

    def reply(self, args):
        if args == ["cluster", "list"]:
            return f"cluster : {C}\nname : demo\n"
        if args == ["server", "list", "--cluster=" + C]:
            return f"server : {S}\nagent-host : worker\nagent-port : 1640\n"
        if args in (["--version"], ["agent", "version"]):
            self.probes.add(args[0])
            return self.build + "\n"
        if args == ["service", "list", "--cluster=" + C]:
            self.probes.add("service")
            return "name : LicenseService\ndescr : Сервис лицензирования\n"
        assert args[0] == "rule" and args[1] in {
            "list",
            "insert",
            "update",
            "remove",
        }, args
        assert {"unsupported", "--version", "agent"} <= self.probes
        flags = dict(arg[2:].split("=", 1) for arg in args[2:])
        assert len(flags) == len(args) - 2
        assert flags.pop("cluster") == C and flags.pop("server") == S
        action = args[1]
        if action == "list":
            assert not flags
            self.needs_readback = False
            return "".join(
                f"rule : {uid}\nobject-type : {row['object_type']}\n"
                f"infobase-name : {row['infobase_name']}\nrule-type : {row['rule_type']}\n"
                f"application-ext : {row['application_ext']}\npriority : {row['priority']}\n\n"
                for uid, row in self.rows
            )
        assert not self.needs_readback
        self.needs_readback = True
        self.writes.append(action)
        if action == "insert":
            uid = NEW
            row = dict(
                object_type=flags.pop("object-type", ""),
                rule_type=flags.pop("rule-type"),
                infobase_name=flags.pop("infobase-name", ""),
                application_ext=flags.pop("application-ext", ""),
            )
        else:
            uid = flags.pop("rule")
            index = [key for key, _ in self.rows].index(uid)
            _, row = self.rows.pop(index)
            if action == "remove":
                assert not flags
                return ""
        # RAC resets priority on a position update unless explicitly supplied.
        pos = int(flags.pop("position"))
        row = dict(row, priority=flags.pop("priority", "0"))
        assert not flags and 0 <= pos <= len(self.rows)
        self.rows.insert(pos, (uid, row))
        return f"rule : {uid}\n" if action == "insert" else ""


@pytest.fixture(
    params=[
        BUILD,
        pytest.param(
            "8.3.27.1559",
            marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux RAC only"),
        ),
    ]
)
def rac(private_minion, monkeypatch, tmp_path, request):
    fake = LegacyRac(request.param)
    # Only replace installation discovery and the process boundary, not the parser.
    (tmp_path / ("rac.exe" if os.name == "nt" else "rac")).touch()
    monkeypatch.setattr(discovery, "select", lambda *a, **kw: tmp_path)
    monkeypatch.setattr(transport, "_capture", fake.capture)
    monkeypatch.setattr(
        state,
        "__salt__",
        {
            "onec_cluster.list": onec_cluster.list_,
            "onec_server.list": onec_server.list_,
            "onec_rule.ensure": api.ensure,
            "onec_rule.remove": api.remove,
            "onec_rule.reconcile": api.reconcile,
        },
    )
    return fake


def converge(rac, fn, before, after, operations, writes, **kwargs):
    rac.rows = [(uid, spec(rule)) for uid, rule in before]
    connection = CONNECTION.copy()
    for test, changed in [(True, True), (False, True), (False, False)]:
        state.__opts__["test"] = test
        rac.connections.clear()
        rac.probes.clear()
        ret = fn(
            "placement",
            agent_host="worker",
            agent_port=1640,
            connection=connection,
            allow_unversioned=True,
            **kwargs,
        )
        assert ret["result"] is (None if test else True), ret
        assert connection == CONNECTION
        assert rac.connections and all(c is rac.connections[0] for c in rac.connections)
        assert not rac.needs_readback
        assert rac.writes == ([] if test else writes)
        assert rac.rows == [
            (uid, spec(rule)) for uid, rule in (before if test else after)
        ]
        if changed:
            change = ret["changes"]
            assert change["unversioned"] is True
            assert change["old"] == [spec(rule) for _, rule in before]
            assert change["new"] == [spec(rule) for _, rule in after]
            assert change["operations"] == operations
            if any(rule == LICENSE for _, rule in before + after):
                assert "service" in rac.probes
        else:
            assert ret["changes"] == {}


@pytest.mark.parametrize("rule", [LICENSE, WILDCARD], ids=["license", "wildcard"])
def test_present_inserts_legacy_selector(rac, rule):
    converge(
        rac,
        state.present,
        [],
        [(NEW, rule)],
        [["insert", 0, None]],
        ["insert"],
        position=0,
        **rule,
    )


def test_present_moves_uuid_without_resetting_priority(rac):
    before = [(A, WILDCARD), (B, LICENSE)]
    converge(
        rac,
        state.present,
        before,
        before[::-1],
        [["move", 0, B]],
        ["update"],
        position=0,
        **LICENSE,
    )


def test_absent_removes_only_the_selected_rule(rac):
    before = [(A, OTHER), (B, LICENSE)]
    converge(
        rac, state.absent, before, before[:1], [["remove", 1, B]], ["remove"], **LICENSE
    )


def test_managed_moves_inserts_and_prunes_in_order(rac):
    converge(
        rac,
        state.managed,
        [(A, OTHER), (B, LICENSE)],
        [(B, LICENSE), (NEW, WILDCARD)],
        [["move", 0, B], ["insert", 1, None], ["remove", 2, A]],
        ["update", "insert", "remove"],
        rules=[LICENSE.copy(), WILDCARD.copy()],
        prune=True,
    )


@pytest.mark.parametrize(
    "fn,params",
    [
        (state.present, WILDCARD),
        (state.absent, WILDCARD),
        (state.managed, {"rules": [WILDCARD]}),
    ],
)
@pytest.mark.parametrize("invalid", [1, "true", None])
def test_state_requires_boolean_opt_in(rac, fn, params, invalid):
    state.__opts__["test"] = False
    ret = fn(
        "placement",
        cluster=C,
        server=S,
        connection=CONNECTION.copy(),
        allow_unversioned=invalid,
        **params,
    )
    assert ret["result"] is False and ret["changes"] == {}, ret
    assert not rac.connections and not rac.writes
