"""Run with Salt Python and the installed wheel in a private Linux network.

Set ONEC_HOST_NETNS to the original network namespace inode BEFORE isolation.
"""

import ast
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

FIX = Path(__file__).resolve().parent / "fixtures"
VERSION = "8.3.25.1234"
ENDPOINT = "fixture.invalid:2545"
TIMEOUT = 17
UID = "abcdef02-1234-4321-8123-123456789abc"
SOURCE = "abcdef00-1234-4321-8123-123456789abc"
CONNECTION = json.dumps(
    {"platform_version": VERSION, "ras": ENDPOINT, "timeout": TIMEOUT}
)


def isolated():
    if not __debug__ or sys.platform != "linux" or not os.getuid() or not os.geteuid():
        raise SystemExit("Run unprivileged on Linux with assertions enabled")
    host = int(os.environ.get("ONEC_HOST_NETNS", "0"))
    if (
        host <= 0
        or host == os.stat("/proc/self/ns/net").st_ino
        or socket.if_nameindex() != [(1, "lo")]
    ):
        raise SystemExit("Require PrivateNetwork and original ONEC_HOST_NETNS")
    os.umask(0o077)


def environment(root):
    return {
        "HOME": str(root),
        "TMPDIR": str(root),
        "PATH": os.defpath,
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "ONEC_HOST_NETNS": os.environ["ONEC_HOST_NETNS"],
    }


def wheel_environment(root):
    env = environment(root)
    if os.environ.get("PYTHONPATH"):
        # One absolute private wheel site, not a checkout or a search list.
        site = Path(os.environ["PYTHONPATH"]).resolve(strict=True)
        assert len(list(site.glob("saltext_onec-*.dist-info"))) == 1
        env["PYTHONPATH"] = str(site)
    return env


def config(root, suite):
    cfg = {
        "id": "onec-test",
        "root_dir": str(root),
        "file_client": "local",
        "minion_id_caching": False,
        "file_roots": {"base": [str(root / "sls")]},
        "pillar_roots": {"base": [str(root / "pillar")]},
    }
    for key in (
        "cachedir",
        "pki_dir",
        "sock_dir",
        "log_file",
        "pidfile",
        "extension_modules",
    ):
        cfg[key] = str(root / key)
    if suite == "demo":
        cfg["onec"] = {"bin_dir": str(root / "bin")}
    elif suite == "batch":
        cfg["log_level_logfile"] = "debug"
    else:
        assert suite == "upgrade"
    return cfg


def prepare(root, suite, python=sys.executable):
    isolated()
    for directory in ("conf", "sls", "bin", "pillar"):
        (root / directory).mkdir()
    (root / "conf/minion").write_text(json.dumps(config(root, suite)))
    return [python, str(Path(__file__).resolve()), "--fixture-salt-call", suite]


def allowed(suite):
    # Never turn documentation, contract lines or caller-supplied flags into CLI actions.
    listings = {("sys.list_functions", "onec*"), ("sys.list_state_functions", "onec*")}
    if suite == "upgrade":
        return listings
    actions = set()
    fixtures = ("demo", "direct") if suite == "demo" else ("batch",)
    for sls in fixtures:
        actions.add(("state.show_sls", sls))
        for dry in (True, False):
            actions.add(("state.apply", sls, f"test={dry}"))
    if suite == "batch":
        return actions | {("onec_cluster.info", "cluster=" + SOURCE)}
    assert suite == "demo"
    return (
        listings
        | actions
        | {
            ("sys.doc", "onec*"),
            ("sys.state_doc", "onec*"),
            ("sys.argspec", "onec*"),
            ("onec_health.writer_status",),
            ("onec_cluster.list", "profile=missing"),
            ("onec_server.list", "cluster=broken"),
            ("onec_server.list", "cluster=abcdef01-1234-4321-8123-123456789abc"),
            ("onec_cluster.list", "connection=" + CONNECTION),
        }
    )


def demo_rac(inline):
    script = (FIX / "rac").read_text()
    if inline:
        script = script.replace("localhost:1545", ENDPOINT)
        script = script.replace("abcdef01-1234-4321-8123-123456789abc", UID)
    return script


def fixture_salt_call():
    isolated()
    root = Path.cwd()
    suite, *args = sys.argv[2:]
    assert tuple(args) in allowed(suite)
    assert root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077
    assert root == Path(os.environ["HOME"])
    for sub in ("conf", "conf/minion", "sls", "pillar"):
        assert (root / sub).resolve(strict=True) == root / sub
    assert json.loads((root / "conf/minion").read_text()) == config(root, suite)
    if args[0] in ("state.apply", "state.show_sls"):
        sls = root / "sls" / (args[1] + ".sls")
        assert sls.resolve(strict=True) == sls
        if suite == "batch":
            from acceptance_requisites import batch_sls

            assert sls.read_text() == batch_sls()
        else:
            expected = "Лаборатория:\n  onec_cluster.managed:\n    - settings:\n        name: Лаборатория\n"
            if args[1] == "direct":
                expected += "    - connection: " + CONNECTION + "\n"
            assert sls.read_text() == expected

    # Install the guard before entering the real Salt CLI. Unlike sitecustomize,
    # a failed bootstrap cannot silently fall through to native discovery.
    from saltext.onec.utils import discovery, transport

    if "PYTHONPATH" in os.environ:
        site = Path(os.environ["PYTHONPATH"]).resolve(strict=True)
        assert Path(transport.__file__).resolve().is_relative_to(site)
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

    def check_tool(binary):
        if suite == "upgrade" or binary not in (root / "bin/rac", selected):
            raise AssertionError("Unexpected 1C tool path")
        if not fixture_trusted(binary, executable=True):
            raise AssertionError("Untrusted fixture path")
        if suite == "batch":
            from acceptance_requisites import batch_rac

            assert binary == selected and binary.read_text() == batch_rac()
        else:
            assert binary.read_text() == demo_rac(binary == selected)

    def guard(event, args):
        if event in ("subprocess.Popen", "os.exec", "os.posix_spawn"):
            binary = Path(os.fsdecode(args[0]))
            if binary.name in discovery.TOOLS:
                check_tool(binary)

    sys.addaudithook(guard)

    def fixture_capture(argv, conn, tag):
        binary = Path(argv[0])
        check_tool(binary)
        inline = binary == selected and suite == "demo"
        assert conn.ras == (ENDPOINT if inline else "localhost:1545")
        if inline and conn.timeout != TIMEOUT:
            raise AssertionError("Per-call timeout not forwarded")
        return capture(argv, conn, tag)

    transport._capture = fixture_capture
    sys.argv = [
        "salt-call",
        "--local",
        "-c",
        str(root / "conf"),
        "--retcode-passthrough",
        "--out=json",
        *args,
    ]
    from salt.scripts import salt_call

    raise SystemExit(salt_call())


def main():
    isolated()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        cli = prepare(root, "demo")
        env = wheel_environment(root)
        rac = root / "bin/rac"
        rac.write_text(demo_rac(False))
        rac.chmod(0o700)
        shutil.copyfile(FIX / "demo.sls", root / "sls/demo.sls")

        def call(*args):
            output = subprocess.check_output(
                [*cli, *args],
                cwd=root,
                env=env,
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
                env=env,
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
        (selected / "rac").write_text(demo_rac(True))
        (selected / "rac").chmod(0o700)
        connection = CONNECTION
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
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("Unexpected arguments")
