"""Offline guard and integrity tests for the disposable native DT probe."""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import live_dt
import pytest


def test_refuse_without_opt_in(tmp_path):
    with pytest.raises(ValueError, match="approval"):
        live_dt.qualify(tmp_path, tmp_path / "ibcmd", None)
    assert not list(tmp_path.iterdir())


def test_verify_module_digest_and_expected_source(tmp_path):
    module = tmp_path / live_dt.MODULE
    module.parent.mkdir(parents=True)
    module.write_text(live_dt.SOURCE, encoding="utf-8-sig")
    before = live_dt.proof(tmp_path)
    assert before
    module.write_text(live_dt.SOURCE.replace("Return", "Ignore"), encoding="utf-8-sig")
    with pytest.raises(ValueError, match="BSL"):
        live_dt.proof(tmp_path)


def test_prepare_only_export_of_new_base(tmp_path):
    f = tmp_path / "Configuration.xml"
    f.write_text(
        '<MetaDataObject><Configuration uuid="11111111-1234-4321-8123-123456789abc"><Properties><Name>Config</Name><Version/></Properties><ChildObjects><Language>Test</Language></ChildObjects></Configuration></MetaDataObject>'
    )
    ident = live_dt.prepare(tmp_path)
    assert ident == "11111111-1234-4321-8123-123456789abc"
    assert live_dt.NAME in f.read_text(encoding="utf-8-sig")
    assert live_dt.proof(tmp_path)
    with pytest.raises(ValueError):
        live_dt.prepare(tmp_path)


@pytest.fixture
def probe(tmp_path, monkeypatch):
    binary = tmp_path / "ibcmd"
    binary.touch()
    monkeypatch.setattr(
        live_dt.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0)
    )
    monkeypatch.setattr(live_dt, "prepare", lambda path: "test-id")
    monkeypatch.setattr(live_dt, "proof", lambda path: "test-digest")

    def run(dump):
        def call(command, *args):
            options = dict(arg.split("=", 1) for arg in args)
            if command in ("onec_ibcmd.create_file", "onec_ibcmd.restore_file"):
                db = Path(options["db_path"])
                db.mkdir()
                (db / "1Cv8.1CD").write_bytes(b"database")
                return None
            if command == "onec_ibcmd.config_info":
                return {"name": live_dt.NAME, "id": "test-id", "metadata_count": 4}
            assert command == "onec_ibcmd.dump_file"
            return dump(Path(options["destination"]))

        return live_dt.qualify(tmp_path, binary, call, approve=True)

    return run


def test_qualify_checks_each_dump_independently(probe):
    outputs = []

    def dump(path):
        outputs.append(path.name)
        size = path.write_bytes(b"first" if path.name == "trial.dt" else b"second")
        return {"path": str(path), "bytes": size}

    assert probe(dump)["dt_bytes"] == len(b"first")
    assert outputs == ["trial.dt", "again.dt"]


@pytest.mark.parametrize("name", ["trial.dt", "again.dt"])
@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "empty",
        "directory",
        "symlink",
        "hardlink",
        "reparse",
        "no_report",
        "wrong_path",
        "wrong_bytes",
        "boolean_bytes",
    ],
)
def test_qualify_rejects_bad_dump(probe, monkeypatch, name, fault):
    def dump(path):
        report = {"path": str(path), "bytes": 1}
        if path.name != name:
            path.write_bytes(b"x")
            return report
        if fault == "missing":
            return report
        if fault == "directory":
            path.mkdir()
        elif fault in ("symlink", "hardlink"):
            target = path.with_suffix(".other")
            target.write_bytes(b"x")
            if fault == "symlink":
                path.symlink_to(target)
            else:
                os.link(target, path)
        else:
            path.write_bytes(b"" if fault == "empty" else b"x")
        report["bytes"] = path.stat().st_size
        if fault == "reparse":
            lstat = Path.lstat

            def marked(p):
                info = lstat(p)
                if p != path:
                    return info
                return SimpleNamespace(
                    st_mode=info.st_mode,
                    st_nlink=info.st_nlink,
                    st_size=info.st_size,
                    st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                )

            monkeypatch.setattr(Path, "lstat", marked)
        elif fault == "no_report":
            return None
        elif fault == "wrong_path":
            report["path"] = str(path.with_suffix(".other"))
        elif fault == "wrong_bytes":
            report["bytes"] = 2
        elif fault == "boolean_bytes":
            report["bytes"] = True
        return report

    with pytest.raises(ValueError, match=name):
        probe(dump)
