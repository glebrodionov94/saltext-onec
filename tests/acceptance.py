"""Linux only: run with the wheel installed beside salt-call, as a non-root user."""

import ast
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FIX = Path(__file__).resolve().parent / "fixtures"
VERSION = "8.3.25.1234"
ENDPOINT = "fixture.invalid:2545"
TIMEOUT = 17
UID = "abcdef02-1234-4321-8123-123456789abc"


def fixture_salt_call():
    # Install the guard before entering the real Salt CLI. Unlike sitecustomize,
    # a failed bootstrap cannot silently fall through to native discovery.
    from saltext.onec.utils import discovery, transport

    root = Path.cwd()
    discovery.roots = lambda: [root / "platform"]

    # This unprivileged private tree cannot be root-owned. Keep the actual
    # selector, but accept only our own fixture paths, never the system tree.
    def fixture_trusted(path, *, executable=False):
        if path in root.parents:
            return not executable
        if path != root and root not in path.parents:
            raise PermissionError
        if path.is_symlink() or path.resolve() != path:
            raise PermissionError
        if not path.exists():
            return False
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise PermissionError
        if executable:
            return path.is_file() and os.access(path, os.X_OK)
        return path.is_dir()

    discovery._trusted = fixture_trusted
    selected = root / "platform" / VERSION / "rac"
    capture = transport._capture

    def guard(event, args):
        if event == "subprocess.Popen":
            binary = Path(os.fsdecode(args[0]))
            if binary.name == "rac" and binary.resolve() not in (
                root / "bin/rac",
                selected,
            ):
                raise AssertionError("Refusing non-fixture RAC")

    sys.addaudithook(guard)

    def fixture_capture(argv, conn, tag):
        if Path(argv[0]).resolve() not in (root / "bin/rac", selected):
            raise AssertionError("Unexpected 1C tool path")
        if Path(argv[0]).resolve() == selected and conn.timeout != TIMEOUT:
            raise AssertionError("Per-call timeout not forwarded")
        return capture(argv, conn, tag)

    transport._capture = fixture_capture
    del sys.argv[1]
    runpy.run_path(shutil.which("salt-call"), run_name="__main__")


def main():
    if os.name != "posix" or os.getuid() == 0 or not __debug__:
        raise SystemExit("Run unprivileged on Linux with assertions enabled")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        for directory in ["conf", "sls", "bin", "pillar"]:
            (root / directory).mkdir()
        rac = root / "bin/rac"
        shutil.copyfile(FIX / "rac", rac)
        rac.chmod(0o700)
        shutil.copyfile(FIX / "demo.sls", root / "sls/demo.sls")
        cfg = {
            "id": "onec-test",
            "file_client": "local",
            "minion_id_caching": False,
            "file_roots": {"base": [str(root / "sls")]},
            "pillar_roots": {"base": [str(root / "pillar")]},
            "onec": {"bin_dir": str(root / "bin")},
        }
        for key in [
            "cachedir",
            "pki_dir",
            "sock_dir",
            "log_file",
            "pidfile",
            "extension_modules",
        ]:
            cfg[key] = str(root / key)
        (root / "conf/minion").write_text(json.dumps(cfg))

        cli = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--fixture-salt-call",
            "--local",
            "-c",
            str(root / "conf"),
            "--retcode-passthrough",
            "--out=json",
        ]

        def call(*args):
            output = subprocess.check_output(
                [*cli, *args],
                cwd=root,
                timeout=180,
            )
            return json.loads(output)["local"]

        for group, method in [
            ("modules", "sys.list_functions"),
            ("states", "sys.list_state_functions"),
        ]:
            expected = set()
            for path in (FIX.parents[1] / "src/saltext/onec" / group).glob("onec*.py"):
                for node in ast.parse(path.read_text(encoding="utf-8")).body:
                    if isinstance(node, ast.FunctionDef) and not node.name.startswith(
                        "_"
                    ):
                        fn = "list" if node.name == "list_" else node.name
                        expected.add(f"{path.stem}.{fn}")
            actual = set(call(method, "onec*"))
            # A stale file from an older wheel must not revive the removed API.
            assert not any(key.startswith("onec_rac.") for key in actual)
            common = {key for key in actual if key.startswith("onec.")}
            assert common == (
                {"onec.tools", "onec.versions", "onec.version", "onec.capabilities"}
                if group == "modules"
                else set()
            )
            assert actual == expected and expected, (
                method,
                expected - actual,
                actual - expected,
            )
            docs = call("sys.doc" if group == "modules" else "sys.state_doc", "onec*")
            assert {k for k in docs if "." in k} == expected
            # Salt strips the reStructuredText directives from sys.*doc output.
            for key in expected:
                marker = f"salt-call --local {key}" if group == "modules" else f"{key}:"
                assert marker in docs[key], key
            if group == "modules":
                spec = call("sys.argspec", "onec*")
                assert set(spec) == expected
                assert spec["onec_cluster.list"]["args"] == ["profile", "connection"]
            print("Salt registered with help", group, len(actual), flush=True)

        for args, code in [
            (["onec_cluster.list", "profile=missing"], "PROFILE_UNKNOWN"),
            (["onec_server.list", "cluster=broken"], "UUID"),
            (
                ["onec_server.list", "cluster=abcdef01-1234-4321-8123-123456789abc"],
                "RAC_FAILED",
            ),
        ]:
            check = subprocess.run(
                [*cli, *args],
                cwd=root,
                timeout=60,
                capture_output=True,
                check=False,
            )
            logs = check.stdout + check.stderr
            assert (
                check.returncode and code.encode() in logs and b"Traceback" not in logs
            ), (args[0], check.returncode, logs[-240:])
            print("clean Salt error", code, flush=True)
        writer_file = root / "cachedir" / "onec-writer.lock"
        idle = {"scope": "cachedir", "busy": False}
        assert call("onec_health.writer_status") == idle and not writer_file.exists()

        def apply(sls, marker):
            lock_existed = writer_file.exists()
            assert "Лаборатория" in call("state.show_sls", sls)
            for dry, result, changed in [
                (True, None, True),
                (False, True, True),
                (False, True, False),
            ]:
                data = call("state.apply", sls, f"test={dry}")
                assert list(data) == [
                    "onec_cluster_|-Лаборатория_|-Лаборатория_|-managed"
                ], data
                state = next(iter(data.values()))
                assert (
                    state["result"] is result and bool(state["changes"]) == changed
                ), data
                if dry:
                    assert not marker.exists() and writer_file.exists() == lock_existed
                else:
                    assert marker.read_text() == "Лаборатория"
                    assert (
                        writer_file.read_bytes() == b""
                        and call("onec_health.writer_status") == idle
                    )
                print(state["comment"], flush=True)

        apply("demo", root / "bin/fixture-name")

        # A distinct UUID catches lost connection data during implicit cluster
        # discovery. A newer decoy prevents accidentally testing latest-only.
        selected = root / "platform" / VERSION
        selected.mkdir(parents=True)
        decoy = root / "platform/8.3.26.1234"
        decoy.mkdir()
        shutil.copy(rac, decoy / "rac")
        script = rac.read_text().replace("localhost:1545", ENDPOINT)
        script = script.replace("abcdef01-1234-4321-8123-123456789abc", UID)
        (selected / "rac").write_text(script)
        (selected / "rac").chmod(0o700)
        connection = json.dumps(
            {"platform_version": VERSION, "ras": ENDPOINT, "timeout": TIMEOUT}
        )
        (root / "sls/direct.sls").write_text(
            (FIX / "demo.sls").read_text() + "    - connection: " + connection + "\n"
        )
        assert call("onec_cluster.list", "connection=" + connection) == [
            {"cluster": UID, "name": "old"}
        ]
        apply("direct", selected / "fixture-name")
        assert call("onec_cluster.list", "connection=" + connection) == [
            {"cluster": UID, "name": "Лаборатория"}
        ]


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture-salt-call"]:
        fixture_salt_call()
    else:
        main()
