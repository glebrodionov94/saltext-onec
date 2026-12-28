"""Opt-in 8.3.27.1559 plain settings checks in a disposable Linux network."""

import os
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from saltext.onec.modules import onec, onec_agent, onec_cluster, onec_server
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

VERSION = "8.3.27.1559"
BIN = Path("/opt/1cv8/x86_64") / VERSION


def require_isolation():
    if (
        not __debug__
        or os.getuid() == 0
        or os.geteuid() == 0
        or os.getenv("ONEC_DISPOSABLE") != "yes"
        or os.getenv("ONEC_PROBE_PLAIN") != "yes"
    ):
        raise SystemExit(
            "Explicit non-root disposable plain probe and assertions required"
        )
    host_ns = int(os.environ["ONEC_HOST_NETNS"])
    if (
        host_ns <= 0
        or os.stat("/proc/self/ns/net").st_ino == host_ns
        or socket.if_nameindex() != [(1, "lo")]
    ):
        raise SystemExit("PrivateNetwork required")
    if os.environ.get("ONEC_BIN") != str(BIN):
        raise SystemExit(f"Expected ONEC_BIN={BIN}")
    for port in (1540, 1541, 2545):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))


@contextmanager
def running(tool, *args):
    process = subprocess.Popen([str(BIN / tool), *args])
    try:
        yield process
    finally:
        process.terminate()
        try:
            process.wait(timeout=55)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def ready(agent, ras):
    for _ in range(25):
        assert agent.poll() is None and ras.poll() is None
        try:
            clusters = onec_cluster.list_()
            if len(clusters) == 1:
                cluster = clusters[0]["cluster"]
                servers = onec_server.list_(cluster)
                # 8.3 omits status and enabled; pin the sole main server by endpoint.
                if len(servers) == 1:
                    server = servers[0]
                    assert server["using"] == "main"
                    assert server["agent_port"] == "1540"
                    assert server["cluster_port"] == "1541"
                    assert onec_agent.version() == VERSION
                    return cluster, server["server"]
        except CommandError:
            pass
        time.sleep(1)
    raise RuntimeError("Disposable cluster and main server not ready")


def verify(cluster, server):
    def snapshot():
        return {
            "cluster": onec_cluster.info(cluster),
            "server": onec_server.info(cluster, server),
        }

    initial = snapshot()
    assert initial["cluster"]["cluster"] == cluster
    assert initial["server"]["server"] == server
    assert all(row["data_version"] is None for row in initial.values())

    def refused(update, settings, dry, error, code, **kwargs):
        try:
            update(settings=settings, test=dry, **kwargs)
        except error as exc:
            assert code in str(exc), exc
        else:
            raise AssertionError(f"Expected refusal: {code}")
        assert snapshot() == initial

    for dry in (True, False):
        refused(
            onec_cluster.update,
            {
                "name": "Запрещённое переименование",
                "lifetime_limit": int(initial["cluster"]["lifetime_limit"]) + 60,
            },
            dry,
            SettingsError,
            "LIFETIME_UNVERIFIED",
            cluster=cluster,
        )

    for mode, update, ref, desired in (
        (
            "cluster",
            onec_cluster.update,
            {"cluster": cluster},
            {"name": "Проверка кластера", "expiration_timeout": 120},
        ),
        (
            "server",
            onec_server.update,
            {"cluster": cluster, "server": server},
            {"connections_limit": 252, "infobases_limit": 12},
        ),
    ):
        original = initial[mode]
        old = {key: type(value)(original[key]) for key, value in desired.items()}
        assert all(old[key] != value for key, value in desired.items())
        refused(
            update,
            desired,
            False,
            VersionFlagUnsupported,
            "RAC_VERSION_REQUIRED",
            write_policy="strict",
            **ref,
        )
        refused(
            update,
            desired,
            False,
            InvocationError,
            "WRITE_POLICY",
            write_policy="read_only",
            **ref,
        )

        # Change one field at a time alongside a matching one, then restore both.
        first, second = desired
        before = initial
        for settings in ({first: desired[first], second: old[second]}, desired, old):
            expected = {key: str(value) for key, value in settings.items()}
            diff = {
                key: {"old": before[mode][key], "new": value}
                for key, value in expected.items()
                if before[mode][key] != value
            }
            assert diff
            typed = {**before[mode]["settings"], **settings}
            after = {**before, mode: {**before[mode], **expected, "settings": typed}}
            for dry in (True, False):
                result = update(**ref, settings=settings, test=dry)
                assert result.get("unversioned") is True
                assert {
                    k: v for k, v in result.items() if k != "unversioned"
                } == diff, result
                assert snapshot() == (before if dry else after)
            for dry in (True, False):
                assert update(**ref, settings=settings, test=dry) == {}
                assert snapshot() == after
            before = after
        assert snapshot() == initial
        print(mode, "refusals, preview, apply, repeat and full restore OK", flush=True)


def main():
    require_isolation()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        os.chdir(td)
        os.environ.update(HOME=td, TMPDIR=td)
        data = Path(td) / "agent"
        data.mkdir()
        opts = {
            "cachedir": td,
            "onec": {"bin_dir": str(BIN), "ras": "127.0.0.1:2545", "timeout": 10},
        }
        for module in (onec, onec_agent, onec_cluster, onec_server):
            module.__opts__ = opts
        tools = onec.tools()
        for tool in ("rac", "ras", "ragent"):
            path = BIN / tool
            assert tools[tool] == str(path) and path.resolve(strict=True) == path
            assert os.access(path, os.X_OK)
        assert onec.version("rac") == onec.version("ras") == VERSION
        try:
            with (
                running(
                    "ragent",
                    "-d",
                    str(data),
                    "-port",
                    "1540",
                    "-regport",
                    "1541",
                    "-range",
                    "1560:1591",
                ) as agent,
                running("ras", "cluster", "--port=2545", "localhost:1540") as ras,
            ):
                targets = ready(agent, ras)
                print("RAC, RAS and agent:", VERSION, flush=True)
                verify(*targets)
        finally:
            os.chdir("/")


if __name__ == "__main__":
    main()
