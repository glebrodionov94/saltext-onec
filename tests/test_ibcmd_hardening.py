"""Offline safety regressions. Never invoke a real IBCMD."""

import os
import stat
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest

from saltext.onec.clients import ibcmd
from saltext.onec.utils import transport


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink fixture")
def test_create_rejects_redirected_work_directory(tmp_path, monkeypatch):
    external = tmp_path / "existing"
    external.mkdir()
    original = external / "1Cv8.1CD"
    original.write_bytes(b"not created by ibcmd")
    original.chmod(0o640)
    target = tmp_path / "new"

    def create(conn, tool, args):
        work = Path(args[3].split("=", 1)[1])
        work.rmdir()
        work.symlink_to(external, target_is_directory=True)

    monkeypatch.setattr(transport, "run", create)
    with pytest.raises(transport.CommandError):
        ibcmd.create_file(None, str(target))
    assert not target.exists()
    assert stat.S_IMODE(original.stat().st_mode) == 0o640
    assert original.stat().st_nlink == 1


@pytest.mark.parametrize("change", ["truncate", "replace", "extra_link"])
def test_publication_checks_original_identity_and_size(tmp_path, monkeypatch, change):
    target = tmp_path / "new"
    publish = ibcmd._publish_dir

    def create(conn, tool, args):
        work = Path(args[3].split("=", 1)[1])
        (work / "1Cv8.1CD").write_bytes(b"database")

    def race(staged, destination):
        publish(staged, destination)
        result = target / "1Cv8.1CD"
        if change == "truncate":
            result.write_bytes(b"")
        elif change == "replace":
            candidate = staged.parent / "db" / result.name
            result.unlink()
            replacement = staged.parent / "other"
            replacement.write_bytes(b"replaced")
            replacement.replace(candidate)
            result.hardlink_to(candidate)
        else:
            (tmp_path / "alias").hardlink_to(result)

    monkeypatch.setattr(transport, "run", create)
    monkeypatch.setattr(ibcmd, "_publish_dir", race)
    with pytest.raises(transport.CommandError):
        ibcmd.create_file(None, str(target))
    assert target.exists()  # Never try to roll back an ambiguous publication.


@pytest.mark.parametrize(
    "where", ["source", "ancestor", "source_file", "output", "work"]
)
def test_reject_reparse_attributes_even_when_not_symlinks(tmp_path, monkeypatch, where):
    parent = tmp_path / "private"
    parent.mkdir()
    db = parent / "db"
    db.mkdir()
    source = db / "1Cv8.1CD"
    source.write_bytes(b"data")
    target = tmp_path / "new"
    flagged = {"source": db, "ancestor": tmp_path, "source_file": source}.get(where)
    lstat = Path.lstat

    def attrs(path):
        info = lstat(path)
        if path != flagged:
            return info
        return SimpleNamespace(
            **{
                key: getattr(info, key)
                for key in dir(info)
                if key.startswith("st_") and key != "st_file_attributes"
            },
            st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
        )

    def create(conn, tool, args):
        nonlocal flagged
        assert where in ("work", "output"), "unsafe input reached command"
        work = Path(args[3].split("=", 1)[1])
        candidate = work / source.name
        candidate.write_bytes(b"new")
        flagged = work if where == "work" else candidate

    monkeypatch.setattr(Path, "lstat", attrs)
    monkeypatch.setattr(transport, "run", create)
    if where in ("work", "output"):
        with pytest.raises(transport.CommandError):
            ibcmd.create_file(None, str(target))
    else:
        with pytest.raises(transport.SettingsError):
            ibcmd.dump_file(None, str(db), str(target.with_suffix(".dt")))
    assert not target.exists()


def test_source_alias_cannot_hide_active_database(tmp_path, monkeypatch):
    active = tmp_path / "live"
    active.mkdir()
    (active / "1Cv8.1CL").touch()
    source = active / "1Cv8.1CD"
    source.write_bytes(b"data")
    alias = tmp_path / "alias"
    alias.mkdir()
    (alias / source.name).hardlink_to(source)
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    with pytest.raises(transport.SettingsError, match="IBCMD_SOURCE"):
        ibcmd.dump_file(None, str(alias), str(tmp_path / "new.dt"))


@pytest.mark.parametrize(
    "value",
    [
        "C:/safe/backup:stream.dt",
        "C:/safe./base",
        "C:/safe/new ",
        "C:/safe/NUL.dt",
        "C:/safe/com¹.log",
        "C:/safe/aux .dt",
        "C:/safe/bad*name",
        "C:/safe/bad|name",
        "C:/safe/CONOUT$",
        "//?/C:/safe/file.dt",
        "//server/share/file.dt",
        "C:relative.dt",
    ],
)
def test_ambiguous_windows_paths_fail_before_io(monkeypatch, value):
    class NoIOPath(PureWindowsPath):
        def lstat(self):
            pytest.fail("must reject unsafe Windows names before filesystem access")

    monkeypatch.setattr(ibcmd, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(ibcmd, "Path", NoIOPath)
    with pytest.raises(transport.InvocationError, match="IBCMD_PATH"):
        ibcmd._path(value, new=True)


_UID = "a824913b-f276-4779-847a-c73907809ebe"
_XML = (
    '<ConfigDumpInfo xmlns="http://v8.1c.ru/8.3/xcf/dumpinfo" format="Hierarchical" version="2.21">'
    "<ConfigVersions>"
    f'<Metadata name="Configuration.Учёт" id="{_UID}">'
    '<Metadata name="Configuration.Учёт.Child"/></Metadata>'
    '<Metadata name="Catalog.Notes"/>'
    "</ConfigVersions></ConfigDumpInfo>"
)


@pytest.mark.parametrize(
    "before,after",
    [
        ("Hierarchical", "unexpected"),
        ("2.21", "broken"),
        ("<ConfigVersions>", "<Other/><ConfigVersions>"),
        ("</ConfigVersions>", "<Other/></ConfigVersions>"),
        ("</ConfigVersions>", "secret</ConfigVersions>"),
        (
            "</ConfigVersions>",
            '<Metadata xmlns="foreign" name="Configuration.Other"/></ConfigVersions>',
        ),
        ("Catalog.Notes", " "),
        (_UID, "-" + _UID),
    ],
)
def test_invalid_inventory_not_silently_counted(tmp_path, before, after):
    xml = tmp_path / "ConfigDumpInfo.xml"
    xml.write_text(_XML.replace(before, after), encoding="utf-8-sig")
    with pytest.raises(transport.CommandError, match="IBCMD_CONFIG"):
        ibcmd._inventory(xml, 1024)


def test_nested_metadata_not_counted_as_direct(tmp_path):
    xml = tmp_path / "ConfigDumpInfo.xml"
    xml.write_text(_XML, encoding="utf-8-sig")
    assert ibcmd._inventory(xml, 1024) == {
        "name": "Учёт",
        "id": _UID,
        "metadata_count": 2,
    }


@pytest.mark.parametrize("alias", ["hardlink", "parent_link"])
def test_inventory_cannot_be_borrowed_from_another_directory(tmp_path, alias):
    external = tmp_path / "outside"
    external.mkdir()
    original = external / "ConfigDumpInfo.xml"
    original.write_text(_XML, encoding="utf-8")
    work = tmp_path / "inventory"
    if alias == "hardlink":
        work.mkdir()
        (work / original.name).hardlink_to(original)
    else:
        if os.name == "nt":
            pytest.skip("POSIX symlink fixture")
        work.symlink_to(external, target_is_directory=True)
    with pytest.raises(transport.CommandError, match="IBCMD_CONFIG"):
        ibcmd._inventory(work / original.name, 1024)


@pytest.mark.parametrize("event", ["lock", "redirect"])
def test_source_is_rechecked_before_command(tmp_path, monkeypatch, event):
    if event == "redirect" and os.name == "nt":
        pytest.skip("POSIX symlink fixture")
    db = tmp_path / "db"
    db.mkdir()
    (db / "1Cv8.1CD").write_bytes(b"data")
    copy = ibcmd.shutil.copyfileobj

    def race(src, dst):
        copy(src, dst)
        if event == "lock":
            (db / "1Cv8.lck").touch()
        else:
            moved = db.rename(tmp_path / "moved")
            db.symlink_to(moved, target_is_directory=True)

    monkeypatch.setattr(ibcmd.shutil, "copyfileobj", race)
    monkeypatch.setattr(transport, "run", lambda *a: pytest.fail("must not run"))
    with pytest.raises(
        (transport.SettingsError, transport.CommandError), match="IBCMD_(SOURCE|BUSY)"
    ):
        ibcmd.config_info(None, str(db))


@pytest.mark.parametrize("event", ["extra_file", "redirect"])
def test_publication_confirms_new_database_directory(tmp_path, monkeypatch, event):
    if event == "redirect" and os.name == "nt":
        pytest.skip("POSIX symlink fixture")
    target = tmp_path / "new"
    publish = ibcmd._publish_dir

    def create(conn, tool, args):
        work = Path(args[3].split("=", 1)[1])
        (work / "1Cv8.1CD").write_bytes(b"new")

    def race(staged, destination):
        publish(staged, destination)
        if event == "extra_file":
            (target / "unexpected").touch()
        else:
            moved = target.rename(tmp_path / "moved")
            target.symlink_to(moved, target_is_directory=True)

    monkeypatch.setattr(transport, "run", create)
    monkeypatch.setattr(ibcmd, "_publish_dir", race)
    with pytest.raises(transport.CommandError, match="IBCMD_OUTPUT"):
        ibcmd.create_file(None, str(target))
    assert target.exists()


def test_inventory_rejects_replacement_during_read(tmp_path, monkeypatch):
    xml = tmp_path / "ConfigDumpInfo.xml"
    xml.write_text(_XML, encoding="utf-8")
    other = tmp_path / "other.xml"
    other.write_text(_XML.replace("Учёт", "База"), encoding="utf-8")
    lstat = Path.lstat

    def race(path):
        info = lstat(path)
        if path == xml and other.exists():
            other.replace(xml)
        return info

    monkeypatch.setattr(Path, "lstat", race)
    with pytest.raises(transport.CommandError, match="IBCMD_CONFIG"):
        ibcmd._inventory(xml, 1024)
