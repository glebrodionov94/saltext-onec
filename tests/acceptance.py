"""Linux only: run with the wheel installed beside salt-call, as a non-root user."""

import ast
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

FIX = Path(__file__).resolve().parent / "fixtures"


def main():
    if os.name != "posix" or os.getuid() == 0 or not __debug__:
        raise SystemExit("Run unprivileged on Linux with assertions enabled")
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

        def call(*args):
            output = subprocess.check_output(
                [
                    "salt-call",
                    "--local",
                    "-c",
                    str(root / "conf"),
                    "--retcode-passthrough",
                    "--out=json",
                    *args,
                ],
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
            assert actual == expected and expected, (
                method,
                expected - actual,
                actual - expected,
            )
            print("Salt registered", group, len(actual), flush=True)

        for args, code in [
            (["onec.clusters", "profile=missing"], "PROFILE_UNKNOWN"),
            (["onec_rac.servers", "cluster=broken"], "UUID"),
            (
                ["onec_rac.servers", "cluster=abcdef01-1234-4321-8123-123456789abc"],
                "RAC_FAILED",
            ),
        ]:
            check = subprocess.run(
                [
                    "salt-call",
                    "--local",
                    "-c",
                    str(root / "conf"),
                    "--retcode-passthrough",
                    "--out=json",
                    *args,
                ],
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
        assert "Лаборатория" in call("state.show_sls", "demo")
        marker = root / "bin/fixture-name"
        writer_file = root / "cachedir" / "onec-writer.lock"
        idle = {"scope": "cachedir", "busy": False}
        assert call("onec_health.writer_status") == idle and not writer_file.exists()
        for dry, result, changed in [
            (True, None, True),
            (False, True, True),
            (False, True, False),
        ]:
            data = call("state.apply", "demo", f"test={dry}")
            assert list(data) == ["onec_|-Лаборатория_|-Лаборатория_|-cluster_named"], (
                data
            )
            state = next(iter(data.values()))
            assert state["result"] is result and bool(state["changes"]) == changed, data
            if dry:
                assert not marker.exists() and not writer_file.exists()
            else:
                assert marker.read_text() == "Лаборатория"
                assert (
                    writer_file.read_bytes() == b""
                    and call("onec_health.writer_status") == idle
                )
            print(state["comment"], flush=True)


if __name__ == "__main__":
    main()
