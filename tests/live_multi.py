"""Opt-in two-agent tests. Only use in a fresh PrivateNetwork systemd unit."""

import json
import os
import socket
import subprocess
import time
from pathlib import Path

from saltext.onec.modules import onec_agent as agent
from saltext.onec.modules import onec_cluster as cluster
from saltext.onec.modules import onec_server as server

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
for mod in (cluster, agent, server):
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
        expect(
            "onec_server.absent",
            "worker",
            lambda: len(workers()) == 1,
            server=sid,
            confirm=sid,
        )
    assert all(p.poll() is None for p in processes)
finally:
    for p in reversed(processes):
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=45)
