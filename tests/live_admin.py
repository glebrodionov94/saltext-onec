"""Disposable administrator acceptance: one Linux build per transient unit.

Require PrivateNetwork=yes, PrivateTmp=yes, a non-root user, ONEC_DISPOSABLE=yes,
ONEC_ADMIN_TEST=yes, ONEC_HOST_NETNS from the host and the exact ONEC_BIN.
No external endpoint, persisted Pillar or Salt CLI.
"""

import os
import resource
import secrets
import socket
import subprocess
import tempfile
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

from saltext.onec.modules import onec, onec_admin, onec_agent, onec_cluster, onec_server
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

LEGACY = "8.3.27.1559"
BUILDS = (LEGACY, "8.5.4.2072")


def require_isolation():
    if (
        not __debug__
        or not os.getuid()
        or not os.geteuid()
        or os.getenv("ONEC_DISPOSABLE") != "yes"
        or os.getenv("ONEC_ADMIN_TEST") != "yes"
    ):
        raise SystemExit(
            "Explicit non-root disposable admin test and assertions required"
        )
    host = int(os.environ.get("ONEC_HOST_NETNS", "0"))
    if (
        host <= 0
        or os.stat("/proc/self/ns/net").st_ino == host
        or socket.if_nameindex() != [(1, "lo")]
    ):
        raise SystemExit("PrivateNetwork required")
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    if not any(
        fields[4] == "/tmp"
        and "/systemd-private-" in fields[3]
        and fields[3].endswith("/tmp")
        for fields in (line.split() for line in mounts)
    ):
        raise SystemExit("PrivateTmp=yes required")
    binary = Path(os.environ.get("ONEC_BIN", ""))
    if binary.name not in BUILDS or binary.parent != Path("/opt/1cv8/x86_64"):
        raise SystemExit("Expected an approved ONEC_BIN")
    for port in (1540, 1541, 2545):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    return binary


@contextmanager
def running(path, *args):
    proc = subprocess.Popen(
        [str(path), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=55)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def ready(agent, ras, version):
    for _ in range(25):
        assert agent.poll() is None and ras.poll() is None
        try:
            clusters = onec_cluster.list_()
            if len(clusters) == 1:
                cluster = clusters[0]["cluster"]
                servers = onec_server.list_(cluster)
                if len(servers) == 1:
                    server = servers[0]
                    assert server["using"] == "main"
                    assert server["agent_port"] == "1540"
                    assert server["cluster_port"] == "1541"
                    assert onec_agent.version() == version
                    for proc in (agent, ras):
                        assert Path(f"/proc/{proc.pid}/exe").resolve(
                            strict=True
                        ) == Path(proc.args[0])
                    return cluster
        except CommandError:
            pass
        time.sleep(1)
    raise RuntimeError("Disposable cluster not ready")


def refused(error, reason, operation, **kwargs):
    try:
        operation(**kwargs)
    except error as exc:
        assert reason in str(exc).upper().replace("-", "_")
    else:
        raise AssertionError("Expected refusal")


def lifecycle(version, scope, **target):
    target["scope"] = scope
    writer, second = scope + "1", scope + "2"
    protected = {**target, "auth": writer}
    caps = onec_admin.capabilities(scope=scope)
    assert caps["scope"] == scope and caps["rac_version"] == version
    assert caps["data_version"] is (version != LEGACY)
    assert onec_admin.list_(**target) == []
    refused(SettingsError, "ADMIN_UNPROTECTED", onec_admin.verify, **protected)

    def roster(*names):
        rows = onec_admin.list_(**(protected if names else target))
        assert sorted(row["name"] for row in rows) == sorted(names)
        for row in rows:
            assert "pwd" in row["auth"].split(",")
            if version == LEGACY:
                assert "read_only" not in row
        return {row["name"]: row for row in rows}

    def change(operation, key, name, before, names, **kwargs):
        args = {**protected, "name": name, **kwargs}
        plan = operation(**args, test=True)
        assert plan[key] == name and plan["scope"] == scope
        assert roster(*before) == before
        assert operation(**args, test=False) == plan
        after = roster(*names)
        for peer in before.keys() & after.keys():
            assert before[peer] == after[peer]
        assert operation(**args, test=False) == {}
        assert roster(*names) == after
        return after

    first = change(
        onec_admin.ensure,
        "added",
        writer,
        {},
        [writer],
        credential=writer,
        bootstrap=True,
    )
    refused(CommandError, "RAC_AUTH_" + scope.upper(), onec_admin.list_, **target)
    assert onec_admin.verify(**protected) is True
    assert onec_admin.exists(second, **protected) is False
    if version == LEGACY:
        assert caps["read_only"] is False
        create = {**protected, "name": second, "credential": second, "test": False}
        refused(
            (SettingsError, CommandError),
            "RAC_VERSION_REQUIRED",
            onec_admin.ensure,
            **create,
            write_policy="strict",
        )
        assert roster(writer) == first
        refused(
            InvocationError if scope == "cluster" else SettingsError,
            "READ_ONLY",
            onec_admin.ensure,
            **create,
            read_only=True,
        )
        assert roster(writer) == first

    both = change(
        onec_admin.ensure, "added", second, first, [writer, second], credential=second
    )
    for name in (writer, second):
        assert onec_admin.info(name, **protected) == both[name]
        assert onec_admin.exists(name, **protected) is True
        assert onec_admin.verify(**target, auth=name) is True
    for dry in (True, False):
        refused(
            SettingsError,
            "CURRENT",
            onec_admin.remove,
            **protected,
            name=writer,
            test=dry,
        )
        assert roster(writer, second) == both
    assert change(onec_admin.remove, "removed", second, both, [writer]) == first
    assert onec_admin.exists(second, **protected) is False
    assert onec_admin.verify(**protected) is True
    print(version, scope, "admin lifecycle OK", flush=True)


def main():
    binary = require_isolation()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        os.chdir(td)
        os.environ.update(HOME=td, TMPDIR=td)
        data = Path(td) / "agent"
        data.mkdir()
        opts = {
            "cachedir": td,
            "onec": {"bin_dir": str(binary), "ras": "127.0.0.1:2545", "timeout": 10},
        }
        for module in (onec, onec_admin, onec_agent, onec_cluster, onec_server):
            module.__opts__ = opts
        tools = onec.tools()
        for tool in ("rac", "ras", "ragent"):
            path = binary / tool
            assert tools[tool] == str(path) and path.resolve(strict=True) == path
            assert path.is_file() and os.access(path, os.X_OK)
        version = binary.name
        assert onec.version("rac") == onec.version("ras") == version
        try:
            with (
                running(
                    binary / "ragent",
                    "-d",
                    str(data),
                    "-port",
                    "1540",
                    "-regport",
                    "1541",
                    "-range",
                    "1560:1591",
                ) as agent,
                running(
                    binary / "ras", "cluster", "--port=2545", "127.0.0.1:1540"
                ) as ras,
            ):
                cluster = ready(agent, ras, version)
                assert onec_admin.list_(scope="agent") == []
                assert onec_admin.list_(scope="cluster", cluster=cluster) == []
                credentials = {
                    name: {"user": name, "password": secrets.token_hex(18)}
                    for name in ("agent1", "agent2", "cluster1", "cluster2")
                }
                onec_admin.__pillar__ = {"onec": {"credentials": credentials}}
                lifecycle(version, "agent")
                lifecycle(version, "cluster", cluster=cluster)
        finally:
            onec_admin.__pillar__ = {}
            os.chdir("/")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - never emit command arguments or credentials
        lines = [
            frame.lineno
            for frame in traceback.extract_tb(exc.__traceback__)
            if frame.filename == __file__
        ]
        raise SystemExit(f"Admin acceptance failed at driver lines {lines}") from None
