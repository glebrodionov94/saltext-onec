"""Exercise the embedded Salt Python driver, not a PowerShell or Windows emulator."""

import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).with_name("live_windows.ps1")
UID = "abcdef01-1234-4321-8123-123456789abc"
NAME = "Тест: Казань"


def test_approval_and_whatif_precede_private_workspace():
    assert SCRIPT.is_file()
    # FileInfo.Directory returns a raw DirectoryInfo without provider properties.
    assert "$item -is [IO.DirectoryInfo]" in SCRIPT.read_text(encoding="ascii")
    text = SCRIPT.read_text(encoding="ascii")
    create = text.index("[IO.Directory]::CreateDirectory")
    assert text.index("if (-not $ApproveReadOnly)") < create
    assert text.index("$PSCmdlet.ShouldProcess(") < create
    assert text.index("SetAccessRuleProtection($true, $false)") < create
    assert text.index("finally {") < text.index("Remove-Item -LiteralPath $work")


@pytest.fixture(scope="module")
def driver():
    text = SCRIPT.read_text(encoding="ascii")
    code = text.split("$driver = @'\n", 1)[1].split("\n'@", 1)[0]
    module = ModuleType("windows_driver")
    exec(compile(code, str(SCRIPT), "exec"), module.__dict__)
    return module


@pytest.mark.parametrize(
    "ras", ["", "localhost", "-x:10", "host:0", "host:65536", "a:1 b:2"]
)
def test_no_inferred_or_invalid_endpoint(driver, ras):
    with pytest.raises(ValueError):
        driver.validate(ras, UID, NAME)


def test_private_configuration_and_resolved_options(driver, tmp_path):
    cfg = driver.config(
        tmp_path, "C:/Program Files/1cv8/bin", "node.test:3645", "cp866"
    )
    assert cfg["onec"] == {
        "bin_dir": "C:/Program Files/1cv8/bin",
        "ras": "node.test:3645",
        "encoding": "cp866",
    }
    assert cfg["file_client"] == "local" and cfg["minion_id_caching"] is False
    assert cfg["winrepo_remotes"] == cfg["winrepo_remotes_ng"] == []
    assert cfg["test"] is True
    driver.verify_config(cfg, json.loads(json.dumps(cfg)))
    for key in (
        "cachedir",
        "log_file",
        "pki_dir",
        "sock_dir",
        "extension_modules",
        "pidfile",
    ):
        assert Path(cfg[key]).parent == tmp_path
        with pytest.raises(ValueError):
            driver.verify_config(cfg, {**cfg, key: "C:/ProgramData/Salt"})
    for key in ("file_roots", "pillar_roots"):
        assert Path(cfg[key]["base"][0]).parent == tmp_path
    with pytest.raises(ValueError):
        driver.verify_config(cfg, {**cfg, "onec": {}})


@pytest.mark.parametrize("uid, name", [("0" * 32, NAME), ("broken", NAME), (UID, " ")])
def test_invalid_identity(driver, uid, name):
    with pytest.raises(ValueError):
        driver.validate("node.test:1234", uid, name)


def test_wheel_pin_and_private_loader_metadata(driver, tmp_path):
    import hashlib
    import zipfile

    wheel = tmp_path / "saltext_onec-1.0-py3-none-any.whl"
    site = tmp_path / "site"
    info = "saltext_onec-1.0.dist-info/"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(info + "METADATA", "Name: saltext-onec\nVersion: 1.0\n")
        archive.writestr(
            info + "entry_points.txt", "[salt.loader]\nonec = saltext.onec\n"
        )
        archive.writestr("saltext/onec/__init__.py", "")
    with pytest.raises(ValueError, match="SHA"):
        driver.unpack(wheel, "0" * 64, site)
    assert not site.exists()
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert driver.unpack(wheel, digest, site) == "1.0"
    assert (site / "saltext/onec/__init__.py").is_file()
    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr("saltext/onec/../../escape.py", "")
    with pytest.raises(ValueError, match="member"):
        driver.unpack(
            wheel, hashlib.sha256(wheel.read_bytes()).hexdigest(), tmp_path / "bad"
        )
    assert not (tmp_path / "escape.py").exists()


def test_exact_loader_surface_including_list_alias(driver, tmp_path):
    (tmp_path / "onec_cluster.py").write_text(
        "def list_(): pass\ndef _private(): pass\n"
    )
    driver.verify_loader(tmp_path, ["onec_cluster.list"])
    for wrong in ([], ["onec_cluster.list_"], ["onec_cluster.list", "onec.extra"]):
        with pytest.raises(ValueError):
            driver.verify_loader(tmp_path, wrong)


@pytest.mark.parametrize(
    "issue",
    [
        None,
        "legacy",
        "no-warning",
        "no-plan-only",
        "unversioned",
        "wrong-name",
        "missing-version",
        "applied",
        "other-diff",
        "changed",
        "lock",
    ],
)
def test_only_a_dry_plan_with_verified_readback(driver, tmp_path, issue):
    calls = []
    lock = tmp_path / "onec-writer.lock"

    def call(fn, *args):
        calls.append(fn)
        assert "cluster=" + UID in args
        if fn == "onec_cluster.info":
            info = {"cluster": UID, "name": NAME, "data_version": "01"}
            if issue in ("legacy", "no-warning", "no-plan-only", "unversioned"):
                info["data_version"] = None
            if issue == "wrong-name":
                info["name"] = "Другой"
            if issue == "missing-version":
                del info["data_version"]
            if issue == "changed" and len(calls) > 1:
                info["data_version"] = "02"
            return info
        assert "test=True" in args and "test=False" not in args
        assert [a for a in args if a.startswith("write_policy=")] == [
            "write_policy=strict"
        ]
        if fn == "onec_cluster.update":
            preview = {"name": {"old": NAME, "new": "onec-qualification-plan"}}
            if issue in ("legacy", "no-warning"):
                preview["plan_only"] = True
            if issue == "unversioned":
                preview["unversioned"] = True
            return preview
        assert fn == "state.single" and args[0] == "onec_cluster.managed"
        assert "name=qualification" in args
        if issue == "lock":
            lock.touch()
        plan = {"old": NAME, "new": "onec-qualification-plan"}
        if issue == "other-diff":
            plan["old"] = "unexpected"
        return {
            "onec_cluster_|-qualification_|-qualification_|-managed": {
                "result": True if issue == "applied" else None,
                "changes": {"name": plan},
                "comment": "RAC_VERSION_REQUIRED: preview only"
                if issue == "legacy"
                else "Planned",
            }
        }

    if issue in (None, "legacy"):
        driver.plan(call, UID, NAME, lock)
    else:
        with pytest.raises(ValueError):
            driver.plan(call, UID, NAME, lock)
    if issue in ("wrong-name", "missing-version"):
        assert calls == ["onec_cluster.info"]
    elif issue in ("no-plan-only", "unversioned"):
        assert calls == [
            "onec_cluster.info",
            "onec_cluster.update",
            "onec_cluster.info",
        ]
    else:
        assert calls == [
            "onec_cluster.info",
            "onec_cluster.update",
            "state.single",
            "onec_cluster.info",
        ]


def test_windows_rename_without_data_version(driver, monkeypatch, tmp_path):
    from types import SimpleNamespace

    from test_updates_win import lab

    from saltext.onec.clients import plain_build, updates
    from saltext.onec.modules import onec_cluster as execution
    from saltext.onec.states import onec_cluster as state

    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32"))
    client = lab("cluster")
    client.row.update(cluster=UID, name=NAME)
    monkeypatch.setattr(execution, "_client", lambda profile: client)
    monkeypatch.setattr(state, "__salt__", {"onec_cluster.update": execution.update})
    previews = []

    def call(fn, *args):
        if fn == "onec_cluster.info":
            return execution.info(UID)
        params = dict(arg.split("=", 1) for arg in args if "=" in arg)
        assert params.pop("test") == "True"
        params["settings"] = json.loads(params["settings"])
        previews.append((fn, params.get("write_policy")))
        if fn == "onec_cluster.update":
            return execution.update(test=True, **params)
        assert fn == "state.single" and args[0] == "onec_cluster.managed"
        monkeypatch.setattr(state, "__opts__", {"test": True})
        result = state.managed(**params)
        assert result["result"] is None, result
        return {"onec_cluster_|-qualification_|-qualification_|-managed": result}

    driver.plan(call, UID, NAME, tmp_path / "onec-writer.lock")
    assert previews == [("onec_cluster.update", "strict"), ("state.single", "strict")]
    assert not client.writes


def test_native_call_argv_and_redacted_failure(driver, monkeypatch, tmp_path):
    import subprocess

    def run(argv, **kwargs):
        assert argv == [
            "salt-call.exe",
            "--local",
            "-c",
            str(tmp_path),
            "--retcode-passthrough",
            "--out=json",
            "sys.list_functions",
            "onec*",
        ]
        assert kwargs["shell"] is False and kwargs["timeout"] > 0
        return subprocess.CompletedProcess(argv, 1, b'{"local": []}', b"sensitive")

    monkeypatch.setattr(driver.subprocess, "run", run)
    with pytest.raises(ValueError, match="sys.list_functions") as exc:
        driver.salt_call("salt-call.exe", tmp_path, "sys.list_functions", "onec*")
    assert "sensitive" not in str(exc.value)


def test_loader_isolation_and_smoke_fail_closed(driver, tmp_path, monkeypatch):
    root = tmp_path / "private"
    conf = root / "conf"
    for folder in ("modules", "states"):
        path = root / folder
        path.mkdir(parents=True)
        (path / "onec_cluster.py").write_text("def list_(): pass\n")
    request = {
        "cluster": UID,
        "name": NAME,
        "call": "salt-call.exe",
        "smoke": "smoke_readonly.py",
    }
    seen = []

    def call(fn, *args):
        seen.append(fn)
        if fn == "config.get":
            assert args == ("id",)
            return identity
        assert fn in ("sys.list_functions", "sys.list_state_functions")
        return ["onec_cluster.list"]

    def fail_smoke(argv, **kwargs):
        assert argv[3:] == [
            request["smoke"],
            "--salt-call",
            request["call"],
            "--config-dir",
            str(conf),
            "--cluster",
            UID,
            "--expected-name=" + NAME,
        ]
        raise TimeoutError

    monkeypatch.setattr(driver.subprocess, "run", fail_smoke)
    identity = "other"
    with pytest.raises(ValueError):
        driver.qualify(call, root, request, conf, root / "lock")
    assert seen == ["config.get"]
    identity = root.name
    with pytest.raises(TimeoutError):
        driver.qualify(call, root, request, conf, root / "lock")
    assert seen[1:] == ["config.get", "sys.list_functions", "sys.list_state_functions"]
