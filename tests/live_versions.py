"""Direct execution and native optimistic guard check outside the main RAS."""

import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_cluster, onec_server
from saltext.onec.utils.transport import SettingsError, VersionConflict

if not __debug__ or os.getuid() == 0 or os.getenv("ONEC_DISPOSABLE") != "yes":
    raise SystemExit("Non-root disposable unit and assertions required")
if socket.if_nameindex() != [(1, "lo")] or os.stat("/proc/self/ns/net").st_ino == int(
    os.environ["ONEC_HOST_NETNS"]
):
    raise SystemExit("Isolated network required")
for port in (1540, 1541, 2545):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
os.umask(0o077)
with tempfile.TemporaryDirectory(dir="/tmp") as td:
    os.chdir(td)
    os.environ.update(HOME=td, TMPDIR=td)
    root = Path(td)
    B = Path(os.environ["ONEC_BIN"])
    ep = "127.0.0.1:2545"
    (root / "agent").mkdir()
    opts = {"cachedir": td, "onec": {"bin_dir": str(B), "ras": ep, "timeout": 10}}
    onec_cluster.__opts__ = onec_server.__opts__ = opts
    agent = subprocess.Popen(
        [
            str(B / "ragent"),
            "-d",
            str(root / "agent"),
            "-port",
            "1540",
            "-regport",
            "1541",
            "-range",
            "1560:1591",
        ]
    )
    ras = subprocess.Popen([str(B / "ras"), "cluster", "--port=2545", "localhost:1540"])
    try:
        for attempt in range(25):
            assert agent.poll() is None and ras.poll() is None
            try:
                rows = onec_cluster.list_()
                if len(rows) == 1:
                    C = rows[0]["cluster"]
                    servers = onec_server.list_(C)
                    if len(servers) == 1 and servers[0]["status"] == "active":
                        break
            except RuntimeError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("No cluster")
        S = servers[0]["server"]
        initial = onec_cluster.info(C)
        for dry in (True, False):
            try:
                onec_cluster.update(
                    C,
                    {
                        "name": "MustNotChange",
                        "lifetime_limit": int(initial["lifetime_limit"]) + 1,
                    },
                    test=dry,
                )
            except SettingsError as e:
                assert "LIFETIME_UNVERIFIED" in str(e)
            else:
                raise AssertionError("unsafe partial update allowed")
        assert onec_cluster.info(C) == initial
        print("Partial update blocked; cluster unchanged")
        for mode, mod, ref, key in [
            ("cluster", onec_cluster, {"cluster": C}, "expiration_timeout"),
            ("server", onec_server, {"cluster": C, "server": S}, "connections_limit"),
        ]:
            before = mod.info(**ref)
            v = before["data_version"]
            old = int(before[key])
            desired = 120 if mode == "cluster" else 252

            def change(value, dry):
                return mod.update(
                    **ref, settings={key: value}, expected_data_version=v, test=dry
                )

            plan = change(desired, True)
            assert plan and mod.info(**ref) == before
            assert change(desired, False) == plan
            after = mod.info(**ref)
            assert after["data_version"] != v and int(after[key]) == desired
            assert change(desired, False) == {}
            for dry in (True, False):
                try:
                    change(old, dry)
                except SettingsError as e:
                    assert "RAC_VERSION_CONFLICT" in str(e)
                else:
                    raise AssertionError("stale accepted")
            assert mod.info(**ref) == after
            print(mode, "plan, apply, repeat and stale guard OK", flush=True)
            # Another administrator tries to revert using the original object version.
            args = [
                mode,
                "update",
                *["--" + k + "=" + val for k, val in ref.items()],
                "--" + key.replace("_", "-") + "=" + str(old),
                "--data-version=" + v,
            ]
            try:
                RacClient(opts, {}).run(args)
            except VersionConflict as err:
                assert "RAC_VERSION_CONFLICT" in str(err)
            else:
                raise AssertionError("native stale attempt accepted")
            assert mod.info(**ref) == after
            print(mode, "native version conflict confirmed")
            assert mod.update(
                **ref,
                settings={key: old},
                expected_data_version=after["data_version"],
                test=False,
            )
            assert int(mod.info(**ref)[key]) == old
        # Test the native CLI separately from the safe Salt guard in this lab only.
        if os.getenv("ONEC_PROBE_LIFETIME") == "yes":
            for rename in (False, True):
                row = onec_cluster.info(C)
                wanted = int(row["lifetime_limit"]) + 60
                args = [
                    "cluster",
                    "update",
                    "--cluster=" + C,
                    "--data-version=" + row["data_version"],
                    "--lifetime-limit=" + str(wanted),
                ]
                if rename:
                    args.append("--name=LifetimeProbe")
                RacClient(opts, {}).run(args)
                result = onec_cluster.info(C)
                assert result["cluster"] == C
                assert result["name"] == ("LifetimeProbe" if rename else row["name"])
                assert int(result["lifetime_limit"]) in (
                    int(row["lifetime_limit"]),
                    wanted,
                )
                print(
                    "Diagnostic only: lifetime update rc=0, renamed:",
                    rename,
                    "value persisted:",
                    int(result["lifetime_limit"]) == wanted,
                    flush=True,
                )

    finally:
        for p in (ras, agent):
            p.terminate()
            p.wait(timeout=55)
        os.chdir("/")
