"""Local IBCMD execution contract; no real database or Salt installation needed."""

from pathlib import Path

import pytest

from saltext.onec.utils import transport


@pytest.fixture
def api(monkeypatch, tmp_path, private_minion):
    from saltext.onec.modules import onec_ibcmd

    cfg = {"bin_dir": str(tmp_path), "ras": "unused:1545"}
    profiles = {"lab": cfg, "other": dict(cfg, bin_dir=str(tmp_path / "other"))}
    monkeypatch.setattr(
        onec_ibcmd,
        "__opts__",
        {"cachedir": private_minion, "onec": {"profiles": profiles}},
    )
    return onec_ibcmd


def test_create_private_new_database(api, tmp_path, monkeypatch):
    target = tmp_path / "Новая база"

    def run(conn, tool, args):
        assert conn.directory == tmp_path and tool == "ibcmd"
        mode, action, data, db = args
        assert (mode, action) == ("infobase", "create")
        assert data.startswith("--data=") and db.startswith("--db-path=")
        work = Path(db.split("=", 1)[1])
        assert work.parent == Path(data.split("=", 1)[1]).parent
        assert not target.exists() and not work.parent.stat().st_mode & 0o077
        (work / "1Cv8.1CD").write_bytes(b"new")
        return "private output"

    monkeypatch.setattr(transport, "run", run)
    assert api.create_file(str(target), profile="lab") == {
        "path": str(target),
        "bytes": 3,
    }
    assert (target / "1Cv8.1CD").read_bytes() == b"new"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize(
    "kind", ["file", "directory", "dangling", "parent_link", "relative", "dotdot"]
)
def test_occupied_or_ambiguous_never_runs(api, tmp_path, monkeypatch, kind):
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    path = tmp_path / "occupied"
    if kind == "file":
        path.touch()
    elif kind == "directory":
        path.mkdir()
    elif kind == "dangling":
        path.symlink_to(tmp_path / "missing")
    elif kind == "parent_link":
        path.symlink_to(tmp_path)
        path /= "child"
    elif kind == "relative":
        path = Path("relative")
    else:
        path = tmp_path / ".." / "nested"
    with pytest.raises(
        transport.InvocationError
        if kind in ("relative", "dotdot")
        else transport.SettingsError
    ):
        api.create_file(str(path), profile="lab")


def test_create_race_cannot_adopt_other_directory(api, tmp_path, monkeypatch):
    target = tmp_path / "new"

    def race(conn, tool, args):
        target.mkdir()
        (Path(args[3].split("=", 1)[1]) / "1Cv8.1CD").write_bytes(b"new")

    monkeypatch.setattr(transport, "run", race)
    with pytest.raises(transport.CommandError):
        api.create_file(str(target), profile="lab")
    assert not list(target.iterdir())


@pytest.mark.parametrize("race", [False, True])
def test_dump_offline_copy_only(api, tmp_path, monkeypatch, race):
    source = tmp_path / "db"
    source.mkdir()
    marker = source / "1Cv8.1CD"
    marker.write_bytes(b"original")
    dest = tmp_path / "new.dt"

    def dump(conn, tool, args):
        mode, action, data, db, out = args
        assert data.startswith("--data=")
        assert (tool, mode, action) == ("ibcmd", "infobase", "dump")
        work = Path(db.removeprefix("--db-path=")) / marker.name
        assert work.read_bytes() == b"original"
        work.write_bytes(b"changed")
        assert Path(out) != dest
        Path(out).write_bytes(b"dump")
        if race:
            dest.write_bytes(b"other")

    monkeypatch.setattr(transport, "run", dump)
    if race:
        with pytest.raises(transport.CommandError):
            api.dump_file(str(source), str(dest), profile="lab")
        assert dest.read_bytes() == b"other"
    else:
        assert api.dump_file(str(source), str(dest), profile="lab") == {
            "path": str(dest),
            "bytes": 4,
        }
        assert dest.read_bytes() == b"dump"
        assert not dest.stat().st_mode & 0o077
    assert marker.read_bytes() == b"original"
    assert set(tmp_path.iterdir()) == {source, dest}


@pytest.mark.parametrize(
    "kind", ["link", "empty", "bad_extension", "nested", "occupied"]
)
def test_invalid_dump_never_runs(api, tmp_path, monkeypatch, kind):
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    db = tmp_path / "db"
    db.mkdir()
    dest = tmp_path / "output.dt"
    source = db / "1Cv8.1CD"
    if kind == "link":
        real = tmp_path / "somefile"
        real.write_bytes(b"data")
        source.symlink_to(real)
    else:
        source.write_bytes(b"" if kind == "empty" else b"db")
    if kind == "bad_extension":
        dest = tmp_path / "file.cf"
    if kind == "nested":
        dest = db / "output.dt"
    if kind == "occupied":
        dest.touch()
    with pytest.raises(
        transport.InvocationError
        if kind in ("nested", "bad_extension")
        else transport.SettingsError
    ):
        api.dump_file(str(db), str(dest), profile="lab")


def test_restore_create_from_dt_only(api, tmp_path, monkeypatch):
    dt = tmp_path / "src.dt"
    dt.write_bytes(b"backup")
    target = tmp_path / "restored"

    def restore(conn, tool, args):
        mode, action, data, db, flag = args
        assert data.startswith("--data=")
        assert (tool, mode, action) == ("ibcmd", "infobase", "create")
        assert flag.startswith("--restore=")
        snapshot = Path(flag.split("=", 1)[1])
        assert not dt.samefile(snapshot) and snapshot.read_bytes() == b"backup"
        work = Path(db.removeprefix("--db-path="))
        assert work.parent == snapshot.parent and not target.exists()
        (work / "1Cv8.1CD").write_bytes(b"db")

    monkeypatch.setattr(transport, "run", restore)
    assert api.restore_file(str(dt), str(target), profile="lab")["bytes"] == 2
    assert dt.read_bytes() == b"backup"
    with pytest.raises(transport.SettingsError):
        api.restore_file(str(dt), str(target), profile="lab")
    assert (target / "1Cv8.1CD").read_bytes() == b"db"


@pytest.mark.parametrize("kind", ["failed", "missing", "empty", "link", "hardlink"])
def test_no_partial_or_link_publication(api, tmp_path, monkeypatch, kind):
    dt = tmp_path / "src.dt"
    dt.write_bytes(b"backup")
    before = dt.stat().st_mode
    target = tmp_path / "restore"

    def fake(conn, tool, args):
        file = Path(args[3].split("=", 1)[1]) / "1Cv8.1CD"
        if kind == "failed":
            file.write_bytes(b"partial")
            raise transport.CommandError("IBCMD_FAILED")
        if kind == "empty":
            file.touch()
        if kind == "link":
            file.symlink_to(dt)
        if kind == "hardlink":
            file.hardlink_to(dt)

    monkeypatch.setattr(transport, "run", fake)
    with pytest.raises(transport.CommandError):
        api.restore_file(str(dt), str(target), profile="lab")
    assert list(tmp_path.iterdir()) == [dt]
    assert dt.stat().st_mode == before


@pytest.mark.parametrize(
    "kind", ["ok", "malformed", "missing", "oversized", "doctype", "foreign"]
)
def test_config_info_only_known_fields(api, tmp_path, monkeypatch, kind):
    db = tmp_path / "db"
    db.mkdir()
    marker = db / "1Cv8.1CD"
    marker.write_bytes(b"original")
    uid = "a824913b-f276-4779-847a-c73907809ebe"
    xml = (
        '<ConfigDumpInfo xmlns="http://v8.1c.ru/8.3/xcf/dumpinfo" version="2.17">'
        "<ConfigVersions>"
        f'<Metadata name="Configuration.Учёт" id="{uid}" other="secret"/>'
        '<Metadata name="Catalog.Notes"/>'
        "</ConfigVersions></ConfigDumpInfo>"
    )

    def export(conn, tool, args):
        mode, action, sub, data, path, output = args
        assert data.startswith("--data=")
        assert (tool, mode, action, sub) == ("ibcmd", "config", "export", "info")
        assert output.startswith("--out=") and path != f"--db-path={db}"
        text = {
            "ok": xml,
            "malformed": "secret",
            "missing": xml.replace("Configuration.", ""),
            "oversized": xml + " " * 1024,
            "doctype": "<!DOCTYPE ConfigDumpInfo>" + xml,
            "foreign": xml.replace("dumpinfo", "secret"),
        }[kind]
        Path(output.split("=", 1)[1]).write_text(text, encoding="utf-8-sig")
        return "secret"

    api.__opts__["onec"]["profiles"]["lab"]["max_output_bytes"] = 1024
    monkeypatch.setattr(transport, "run", export)
    if kind == "ok":
        assert api.config_info(str(db), profile="lab") == {
            "name": "Учёт",
            "id": uid,
            "metadata_count": 2,
        }
    else:
        with pytest.raises(transport.CommandError) as error:
            api.config_info(str(db), profile="lab")
        assert "secret" not in str(error.value)
    assert marker.read_bytes() == b"original"


def test_publish_database_directory_as_a_unit(api, tmp_path, monkeypatch):
    import os

    target = tmp_path / "new"
    link = os.link

    def no_visible_empty_database(src, dst, **kwargs):
        assert not target.exists(), "must never expose an empty or redirectable target"
        return link(src, dst, **kwargs)

    def create(conn, tool, args):
        db = Path(args[3].split("=", 1)[1])
        (db / "1Cv8.1CD").write_bytes(b"new")
        (db / "lock").touch()

    monkeypatch.setattr(transport, "run", create)
    monkeypatch.setattr(os, "link", no_visible_empty_database)
    api.create_file(str(target), profile="lab")
    assert list(target.iterdir()) == [target / "1Cv8.1CD"]


def test_failed_cli_redacted_and_not_retried(api, tmp_path):
    import os

    if os.name == "nt":
        pytest.skip("POSIX executable fixture")
    binary = tmp_path / "ibcmd"
    binary.write_text(
        """#!/bin/sh
printf x >> "$(dirname "$0")/calls"
printf secret >&2
exit 1
"""
    )
    binary.chmod(0o700)
    target = tmp_path / "target"
    with pytest.raises(transport.CommandError, match="IBCMD_FAILED") as error:
        api.create_file(str(target), profile="lab")
    assert "secret" not in str(error.value)
    assert not target.exists()
    assert (tmp_path / "calls").read_text() == "x"


def test_reject_foreign_separators_before_resolution(api, tmp_path, monkeypatch):
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    with pytest.raises(transport.InvocationError):
        api.create_file(str(tmp_path / r"\host\share"), profile="lab")


@pytest.mark.parametrize(
    "message,code",
    [
        (
            "[WARN] Недопустимое состояние объекта license != nullptr [ibcmd - src/ib-server-management/src/managementServerImpl.cpp (1286)]",
            "IBCMD_LICENSE_CONTEXT",
        ),
        ("Network is unreachable", "IBCMD_FAILED"),
        ("Ошибка: license", "IBCMD_FAILED"),
    ],
)
def test_ibcmd_reports_distinct_license_context_without_details(message, code):
    err = transport._failure("ibcmd", message + " PRIVATE")
    assert str(err).startswith(code + ":") and "PRIVATE" not in str(err)


@pytest.mark.parametrize("body", ["", "garbage", "<Metadata/>", "<Unknown/>"])
@pytest.mark.parametrize("version", ["2.20", "2.21", "2.99"])
def test_only_explicit_empty_config(tmp_path, body, version):
    from saltext.onec.clients.ibcmd import _inventory

    xml = tmp_path / "ConfigDumpInfo.xml"
    xml.write_text(
        f'<ConfigDumpInfo xmlns="http://v8.1c.ru/8.3/xcf/dumpinfo" format="Hierarchical" version="{version}"><ConfigVersions>'
        + body
        + "</ConfigVersions></ConfigDumpInfo>",
        encoding="utf-8-sig",
    )
    if body or version == "2.99":
        with pytest.raises(transport.CommandError):
            _inventory(xml, 1024)
    else:
        assert _inventory(xml, 1024) == {"metadata_count": 0, "name": None, "id": None}


@pytest.mark.parametrize(
    "case", ["directory", "linux", "denied", "partial", "other", "timeout", "twice"]
)
def test_directory_export_is_bounded_and_only_for_exact_path(
    api, tmp_path, monkeypatch, case
):
    db = tmp_path / "db"
    db.mkdir()
    marker = db / "1Cv8.1CD"
    marker.write_bytes(b"original")
    calls = []

    def run(conn, tool, args):
        assert tool == "ibcmd" and args[:3] == ["config", "export", "info"]
        out = Path(args[-1].split("=", 1)[1])
        calls.append(out)
        if len(calls) == 1:
            if case in ("linux", "denied"):
                code = "2(0x00000002)" if case == "linux" else "13(0x0000000d)"
                raise transport._failure(
                    tool, f"'{out}/ConfigDumpInfo.xml'. {code}: diagnostic"
                )
            if case == "partial":
                out.write_bytes(b"partial")
            if case == "other":
                raise transport._failure(tool, "ConfigDumpInfo.xml")
            if case == "timeout":
                raise transport.CommandError("IBCMD_TIMEOUT")
            raise transport._failure(
                tool, r"'private\ConfigDumpInfo.xml\ConfigDumpInfo.xml'. 3(0x00000003)"
            )
        assert len(calls) == 2 and out.is_dir() and out.parent == calls[0].parent
        if case == "twice":
            raise transport._failure(
                tool, r"'private\ConfigDumpInfo.xml\ConfigDumpInfo.xml'. 3(0x00000003)"
            )
        (out / "ConfigDumpInfo.xml").write_text(
            '<ConfigDumpInfo xmlns="http://v8.1c.ru/8.3/xcf/dumpinfo" format="Hierarchical" version="2.21"><ConfigVersions/></ConfigDumpInfo>'
        )

    monkeypatch.setattr(transport, "run", run)
    if case in ("directory", "linux"):
        assert api.config_info(str(db), profile="lab")["metadata_count"] == 0
    else:
        with pytest.raises(transport.CommandError):
            api.config_info(str(db), profile="lab")
    assert len(calls) == (2 if case in ("directory", "linux", "twice") else 1)
    assert marker.read_bytes() == b"original" and not calls[0].parent.exists()


@pytest.mark.parametrize("operation", ["create_file", "dump_file", "restore_file"])
def test_success_with_unknown_stderr_never_publishes(
    api, tmp_path, monkeypatch, operation
):
    (tmp_path / "ibcmd").touch()
    db = tmp_path / "db"
    db.mkdir()
    (db / "1Cv8.1CD").write_bytes(b"data")
    dt = tmp_path / "in.dt"
    dt.write_bytes(b"backup")
    target = tmp_path / ("new.dt" if operation == "dump_file" else "new")
    args = {
        "create_file": [target],
        "dump_file": [db, target],
        "restore_file": [dt, target],
    }[operation]

    def capture(argv, conn, tag):
        if operation == "dump_file":
            candidate = Path(argv[-1])
        else:
            candidate = (
                Path(
                    next(a.split("=", 1)[1] for a in argv if a.startswith("--db-path="))
                )
                / "1Cv8.1CD"
            )
        candidate.write_bytes(b"partial")
        return 0, b"OK", b"SECRET"

    monkeypatch.setattr(transport, "_capture", capture)
    with pytest.raises(transport.CommandError, match="IBCMD_STDERR") as err:
        getattr(api, operation)(*map(str, args), profile="lab")
    assert not target.exists() and "SECRET" not in str(err.value)


@pytest.mark.parametrize(
    "operation,args",
    [
        ("create_file", [None]),
        ("dump_file", ["/missing", "bad.dt"]),
        ("restore_file", ["bad.ext", "/db"]),
        ("config_info", ["relative"]),
    ],
)
def test_bad_path_before_tool_discovery(api, operation, args, monkeypatch):
    monkeypatch.setattr(
        api, "_connection", lambda *a, **kw: pytest.fail("tool discovery")
    )
    with pytest.raises(transport.InvocationError):
        getattr(api, operation)(*args, profile="lab")


@pytest.mark.parametrize(
    "operation", ["create_file", "dump_file", "restore_file", "config_info"]
)
def test_occupied_or_missing_precedes_binary_selection(
    api, tmp_path, monkeypatch, operation
):
    monkeypatch.setattr(
        api, "_connection", lambda *a, **kw: pytest.fail("tool discovery")
    )
    missing = tmp_path / "missing"
    args = {
        "create_file": [tmp_path],
        "dump_file": [missing, tmp_path / "backup.dt"],
        "restore_file": [tmp_path / "backup.dt", tmp_path],
        "config_info": [missing],
    }[operation]
    with pytest.raises(transport.SettingsError):
        getattr(api, operation)(*map(str, args), profile="lab")


@pytest.mark.parametrize("suffix", ["/", "/."])
def test_dump_does_not_reinterpret_directory_as_file(
    api, tmp_path, monkeypatch, suffix
):
    db = tmp_path / "db"
    db.mkdir()
    (db / "1Cv8.1CD").write_bytes(b"data")
    target = tmp_path / "unexpected.dt"
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    with pytest.raises(transport.InvocationError):
        api.dump_file(str(db), str(target) + suffix, profile="lab")
    assert not target.exists()
