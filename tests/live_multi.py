"""Opt-in two-agent tests. Only use in a fresh PrivateNetwork systemd unit."""

import json
import os
import socket
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from saltext.onec.modules import onec_agent as agent
from saltext.onec.modules import onec_cluster as cluster
from saltext.onec.modules import onec_rule as rule
from saltext.onec.modules import onec_server as server
from saltext.onec.utils.parser import _blocks, created_id, rows

if not __debug__ or os.getuid() == 0 or os.getenv("ONEC_DISPOSABLE") != "yes":
    raise SystemExit("Requires unprivileged disposable lab")
if socket.if_nameindex() != [(1, "lo")] or os.stat("/proc/self/ns/net").st_ino == int(
    os.environ["ONEC_HOST_NETNS"]
):
    raise SystemExit("Need an isolated network namespace")
root = Path.cwd()
if root.stat().st_mode & 0o077 or list(root.iterdir()):
    raise SystemExit("Need empty private directory")
os.umask(0o077)
os.environ.update(HOME=str(root), TMPDIR=str(root))
bin_dir = Path(os.environ["ONEC_BIN"]).resolve(strict=True)
for port in (1540, 1541, 1545, 1640, 1641, 1645, 1741):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
for sub in ("conf", "sls", "pillar"):
    (root / sub).mkdir()
config = {
    "id": "private-multi",
    "file_client": "local",
    "minion_id_caching": False,
    "file_roots": {"base": [str(root / "sls")]},
    "pillar_roots": {"base": [str(root / "pillar")]},
    "onec": {
        "profiles": {
            key: {"bin_dir": str(bin_dir), "ras": f"localhost:{port}", "timeout": 15}
            for key, port in [("alpha", 1545), ("beta", 1645)]
        }
    },
}
for key in (
    "cachedir",
    "log_file",
    "pki_dir",
    "extension_modules",
    "sock_dir",
    "pidfile",
):
    config[key] = str(root / key)
(root / "conf/minion").write_text(json.dumps(config))
for mod in (cluster, agent, server, rule):
    mod.__opts__ = config


def sc(*args, fail=False):
    cmd = [
        "salt-call",
        "--local",
        "-c",
        str(root / "conf"),
        "--retcode-passthrough",
        "--out=json",
        *args,
    ]
    p = subprocess.run(cmd, capture_output=True, timeout=80, check=False)
    if bool(p.returncode) != fail:
        print(p.stdout.decode()[-1500:], p.stderr.decode()[-400:])
        raise RuntimeError("Unexpected Salt result")
    return json.loads(p.stdout)["local"]


def expect(fn, name, want, **params):
    args = [
        "state.single",
        fn,
        "name=" + name,
        "profile=alpha",
        *[key + "=" + json.dumps(value) for key, value in params.items()],
    ]
    for test, changes in [(True, True), (False, True), (False, False)]:
        before = inventory()
        result = next(iter(sc(*args, "test=" + str(test)).values()))
        assert bool(result["changes"]) == changes and result["result"] is (
            None if test else True
        ), result
        after = inventory()
        assert after[1] == baseline[1], "Untargeted profile modified"
        if test or not changes:
            assert before == after, "Unexpected mutation"
        else:
            assert want(), "Write not independently confirmed"
    print("dry-run, apply, no-op:", fn)


def inventory():
    return [(cluster.list_(p), agent.info(profile=p)) for p in ("alpha", "beta")] + [
        server.list_(C, profile="alpha")
    ]


def ready(proc, ras, p):
    for _ in range(40):
        assert proc.poll() is None and ras.poll() is None
        try:
            entries = cluster.list_(p)
            if (
                len(entries) == 1
                and server.list_(entries[0]["cluster"], profile=p)[0]["status"]
                == "active"
            ):
                return entries[0]
        except (RuntimeError, IndexError):
            pass
        time.sleep(1)
    raise RuntimeError("No healthy cluster")


def check_versioned_plan(worker):
    """The opt-in must not switch a modern RAC to opaque legacy selectors."""
    plan = rule.ensure(
        C,
        worker,
        profile="alpha",
        rule_type="always",
        object_type="LicenseService",
        priority=7,
        allow_unversioned=True,
        test=True,
    )
    assert "unversioned" not in plan
    assert plan["old"] == [] and plan["operations"] == [["insert", 0, None]]
    assert plan["new"] == [
        {
            "object_variant": "service",
            "service": "0",
            "infobase_name": "",
            "application_ext": "",
            "rule_type": "always",
            "priority": "7",
        }
    ]


def check_rule_compat(worker, main_id, main_before):
    """Exercise old arguments on native RAC 8.5.4.2072, NOT RAC 8.5.1."""
    assert worker != main_id
    profile = config["onec"]["profiles"]["alpha"]

    def rac(*args):
        result = subprocess.run(
            [str(bin_dir / "rac"), *args],
            capture_output=True,
            check=True,
            timeout=profile["timeout"],
            encoding="utf-8",
        )
        assert not result.stderr.strip(), "Unexpected RAC diagnostics"
        return result.stdout

    assert rac("--version").strip() == "8.5.4.2072"

    def native(action, sid, *args):
        return rac(
            "rule", action, "--cluster=" + C, "--server=" + sid, *args, profile["ras"]
        )

    def snapshot():
        # Pin both roles and compare the entire ordered inventories, not just counts.
        roster = server.list_(C, profile="alpha")
        assert sorted((r["server"], r["using"]) for r in roster) == sorted(
            [(main_id, "main"), (worker, "normal")]
        )
        assert rule.list_(C, main_id, profile="alpha") == main_before
        items, _ = rows(native("list", worker), "rule")
        for item in items:
            detail = native("info", worker, "--rule=" + item["rule"])
            assert rows(detail, "rule")[0] == [item]
        # Keep the real modern version for drift/ack checks only, never for writes.
        versioned, version = rows(
            native("list", worker, "--get-data-version"), "rule", layout="trailer"
        )
        assert versioned == items
        return items, version

    expected, version = snapshot()
    assert expected == []
    check_versioned_plan(worker)
    assert snapshot() == (expected, version), "Dry run changed rule inventory"

    def edit(action, *args, spec=None, index=None, position=None):
        nonlocal version
        assert snapshot() == (expected, version), "Rule drift before native write"
        assert os.getenv("ONEC_WORKER_TEST") == "yes"
        assert os.getenv("ONEC_RULE_COMPAT_TEST") == "yes"
        reply = native(action, worker, *args)
        actual, version = snapshot()
        ack = list(_blocks(reply))
        if ack:
            (record,) = ack
            if "data-version" in record:
                assert record["data-version"] == version
        if action == "insert":
            uid = created_id(reply, "rule")
            assert uid and uid not in {r["rule"] for r in expected + main_before}
            expected.append({**spec, "rule": uid, "active": "no"})
        else:
            item = expected.pop(index)
            if ack and ack != [{"data-version": version}]:
                assert created_id(reply, "rule") == item["rule"]
            if action == "update":
                expected.insert(position, item)
        assert actual == expected, "Unexpected native rule order, UUID or fields"

    def insert(kind, priority, *, license_service=False, name=""):
        args = [
            f"--position={len(expected)}",
            "--rule-type=" + kind,
            "--priority=" + priority,
        ]
        selector = {"object-type": ""}
        if license_service:
            args.append("--object-type=LicenseService")
            selector = {"object-variant": "service", "service": "0"}
        if name:
            args.append("--infobase-name=" + name)
        spec = {
            **selector,
            "rule-type": kind,
            "priority": priority,
            "infobase-name": name,
            "application-ext": "",
        }
        edit("insert", *args, spec=spec)

    insert("always", "7", license_service=True)
    insert("never", "3")  # Wildcard: omit --object-type entirely.
    insert("auto", "5", name="compat_" + uuid4().hex)
    for index, position in [(2, 0), (0, 2)]:
        item = expected[index]
        edit(
            "update",
            "--rule=" + item["rule"],
            f"--position={position}",
            "--priority=" + item["priority"],
            index=index,
            position=position,
        )
    for index in (1, 0, -1):  # Middle, first, last.
        edit("remove", "--rule=" + expected[index]["rule"], index=index)
    assert expected == []
    print("Old rule arguments on RAC 8.5.4.2072 verified; not RAC 8.5.1", flush=True)


def check_rules(worker):
    """Independent readbacks on two agents. Only edit the secondary worker."""
    target = dict(cluster=C, server=worker, profile="alpha")

    def listing():
        return rule.list_(**target)

    main_id = next(
        x["server"] for x in server.list_(C, profile="alpha") if x["using"] == "main"
    )
    main_before = rule.list_(C, main_id, profile="alpha")
    assert listing() == []

    def reconcile(state, selector, action, position=None):
        params = dict(
            cluster=C,
            server=worker,
            object_type=selector,
            priority=7 if selector else 0,
            rule_type=action,
            profile="alpha",
        )
        if position is not None:
            params["position"] = position
        sls = {"targeted": {"onec_rule." + state: [{k: v} for k, v in params.items()]}}
        (root / "sls/rulecheck.sls").write_text(json.dumps(sls))
        for dry, changed in [(True, True), (False, True), (False, False)]:
            prev = listing()
            result = sc("state.apply", "rulecheck", "test=" + str(dry))
            assert list(result) == ["onec_rule_|-targeted_|-targeted_|-" + state]
            ret = next(iter(result.values()))
            assert (
                ret["result"] is (None if dry else True)
                and bool(ret["changes"]) == changed
            ), ret
            current = listing()
            if dry or not changed:
                assert current == prev
            else:
                assert len(current) == len(prev) + (1 if state == "present" else -1)
            assert rule.list_(C, main_id, profile="alpha") == main_before
        print(
            "verified plan / apply / repeat", state, selector or "wildcard", flush=True
        )

    reconcile("present", "LicenseService", "always", 0)
    (license_row,) = listing()
    assert license_row["object_variant"] == "service" and license_row["service"] == "0"
    assert rule.info(rule=license_row["rule"], **target) == license_row
    reconcile("present", "", "never", 1)
    pair = listing()
    assert (
        pair[0] == license_row
        and pair[1]["object_type"] == ""
        and pair[1]["rule_type"] == "never"
    )
    assert rule.pending(**target) == pair and all(r["active"] == "no" for r in pair)
    # Exercise native move acknowledgements before any activation. A move
    # must preserve the UUID, the nonzero priority and every neighbouring row.
    assert license_row["priority"] == "7"
    for pos, expected in [(1, pair[::-1]), (0, pair)]:
        move = dict(
            **target,
            object_type="LicenseService",
            rule_type="always",
            priority=7,
            position=pos,
        )
        prev = listing()
        plan = rule.ensure(**move)
        assert (
            plan["operations"] == [["move", pos, license_row["rule"]]]
            and listing() == prev
        )
        assert rule.ensure(**move, test=False) == plan
        assert listing() == expected
        assert rule.ensure(**move, test=False) == {} and listing() == expected
        assert rule.list_(C, main_id, profile="alpha") == main_before
    print("both moves verified with UUID and priority preserved", flush=True)
    assert rule.apply(C, C, profile="alpha") == {"submitted": "partial"}
    for attempt in range(10):
        active = listing()
        if active == [dict(row, active="yes") for row in pair]:
            break
        time.sleep(1)
    else:
        raise AssertionError("Partial application not confirmed")
    assert rule.pending(**target) == []
    print(
        "after explicit partial, observed active:",
        [r["active"] for r in active],
        flush=True,
    )
    reconcile("absent", "LicenseService", "always")
    assert listing()[0]["rule"] == pair[1]["rule"]
    reconcile("absent", "", "never")
    assert not listing()
    assert rule.apply(C, C, mode="full", profile="alpha") == {"submitted": "full"}
    if os.getenv("ONEC_RULE_COMPAT_TEST") == "yes":
        check_rule_compat(worker, main_id, main_before)
    report = server.wait_idle(**target, drain_timeout=30, drain_interval=2)
    assert report["server"] == worker and report["idle"] and not report["unknown"]
    assert server.workload(**target)["idle"]
    print("idle secondary worker", report, flush=True)


processes = []
try:
    for group in (15, 16):
        directory = root / f"agent-{group}"
        directory.mkdir()
        proc = subprocess.Popen(
            [
                str(bin_dir / "ragent"),
                "-d",
                str(directory),
                "-port",
                f"{group}40",
                "-regport",
                f"{group}41",
                "-range",
                f"{group}60:{group}91",
            ]
        )
        processes.append(proc)
        ras = subprocess.Popen(
            [
                str(bin_dir / "ras"),
                "cluster",
                f"--port={group}45",
                f"localhost:{group}40",
            ]
        )
        processes.append(ras)
    main = ready(processes[0], processes[1], "alpha")
    other = ready(processes[2], processes[3], "beta")
    C = main["cluster"]
    assert C != other["cluster"]
    host = main["host"]
    baseline = inventory()
    print("isolated agents verified", host)
    expect(
        "onec_agent.managed",
        "limits",
        lambda: agent.info(profile="alpha")["agent_user_auth_lock_duration"] == "950",
        settings={"agent_user_auth_lock_duration": 950},
    )
    expect(
        "onec_cluster.present",
        "Auxiliary",
        lambda: len(cluster.list_("alpha")) == 2,
        host=host,
        port=1741,
    )
    aux = next(item for item in cluster.list_("alpha") if item["name"] == "Auxiliary")[
        "cluster"
    ]
    blocked = next(
        iter(
            sc(
                "state.single",
                "onec_cluster.managed",
                "name=ambiguous",
                'settings={"name":"NO"}',
                "profile=alpha",
                "test=False",
                fail=True,
            ).values()
        )
    )
    assert not blocked["changes"] and "2 clusters" in blocked["comment"]
    expect(
        "onec_cluster.absent",
        "Auxiliary",
        lambda: cluster.list_("alpha") == [main],
        cluster=aux,
        confirm=aux,
    )
    blocked = next(
        iter(
            sc(
                "state.single",
                "onec_cluster.absent",
                "name=" + main["name"],
                "cluster=" + C,
                "confirm=" + C,
                "profile=alpha",
                "test=False",
                fail=True,
            ).values()
        )
    )
    assert "CLUSTER_PROTECTED" in blocked["comment"] and not blocked["changes"]
    print("last-cluster and ambiguity safeguards OK")
    if os.getenv("ONEC_WORKER_TEST") == "yes":

        def workers():
            return server.list_(C, profile="alpha")

        expect(
            "onec_server.present",
            "127.0.0.1",
            lambda: len(workers()) == 2,
            agent_port=1640,
            port_range="1660:1691",
            settings={"using": "normal", "name": "Secondary"},
        )
        sid = next(x["server"] for x in workers() if x["agent_port"] == "1640")

        def flag():
            return next(x for x in workers() if x["server"] == sid)["enabled"]

        if os.getenv("ONEC_CORP_TEST") == "yes":
            expect("onec_server.disabled", "worker", lambda: flag() == "no", server=sid)
            expect("onec_server.enabled", "worker", lambda: flag() == "yes", server=sid)
            expect("onec_server.disabled", "worker", lambda: flag() == "no", server=sid)
        else:
            before = inventory()
            assert flag() == "yes"
            args = [
                "state.single",
                "onec_server.disabled",
                "name=worker",
                "server=" + sid,
                "profile=alpha",
            ]
            plan = next(iter(sc(*args, "test=True").values()))
            assert plan["result"] is None and plan["changes"] and inventory() == before
            response = next(iter(sc(*args, "test=False", fail=True).values()))
            assert (
                response["result"] is False
                and "RAC_LICENSE_REQUIRED" in response["comment"]
            ), response
            assert not response["changes"] and inventory() == before
            print("CORP refusal verified; enable/disable success path NOT qualified")
        check_rules(sid)
        expect(
            "onec_server.absent",
            "worker",
            lambda: len(workers()) == 1,
            server=sid,
            confirm=sid,
            activity_scope="server",
            wait_idle=True,
            drain_timeout=30,
            drain_interval=2,
        )
        assert rule.apply(C, C, mode="full", profile="alpha") == {"submitted": "full"}
        assert len(workers()) == 1 and inventory()[1] == baseline[1]
    assert all(p.poll() is None for p in processes)
finally:
    for p in reversed(processes):
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=45)
