"""Offline single-file infobases. IBCMD sees only private working copies."""

import ctypes
import os
import re
import shutil
import stat
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from saltext.onec.utils import transport
from saltext.onec.utils.transport import CommandError, SettingsError

_DB = "1Cv8.1CD"


def _path(value, *, new=False, dt=False):
    if not isinstance(value, str) or not value.isprintable() or '"' in value:
        raise SettingsError("IBCMD_PATH: expected local path")
    path = Path(value)
    if (
        not path.is_absolute()
        or value.startswith(("//", "\\"))
        or (os.name != "nt" and "\\" in value)
        or not path.name
        or ".." in path.parts
        or (dt and path.suffix.lower() != ".dt")
    ):
        raise SettingsError("IBCMD_PATH: expected absolute database or DT path")
    try:
        if path.parent.resolve(strict=True) != path.parent or path.is_symlink():
            raise SettingsError("IBCMD_PATH: unsafe path")
        if new and path.exists():
            raise SettingsError("IBCMD_EXISTS: destination occupied")
    except (OSError, RuntimeError):
        raise SettingsError("IBCMD_PATH: cannot validate path") from None
    return path


@contextmanager
def _workspace(target):
    try:
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            root = Path(tmp)
            (root / "db").mkdir()
            (root / "data").mkdir()
            yield root
    except OSError:
        raise CommandError("IBCMD_IO: check filesystem and destination") from None


def _run(conn, root, command, *args):
    return transport.run(
        conn,
        "ibcmd",
        [*command, f"--data={root / 'data'}", f"--db-path={root / 'db'}", *args],
    )


def _publish_dir(staged, target):
    # POSIX rename can silently replace an empty directory. Never emulate
    # RENAME_NOREPLACE with a check-then-rename sequence.
    if os.name == "nt":
        os.rename(staged, target)
        return
    if sys.platform != "linux":
        raise CommandError("IBCMD_PUBLISH: atomic publication unavailable")
    rename = getattr(ctypes.CDLL(None), "renameat2", None)
    if rename is None:
        raise CommandError("IBCMD_PUBLISH: renameat2 unavailable")
    at_fdcwd, noreplace = -100, 1
    if rename(at_fdcwd, os.fsencode(staged), at_fdcwd, os.fsencode(target), noreplace):
        raise CommandError("IBCMD_PUBLISH: cannot publish new directory")


def _publish(candidate, target, *, database=True):
    info = candidate.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size or info.st_nlink != 1:
        raise CommandError("IBCMD_OUTPUT: expected nonempty file")
    candidate.chmod(0o600)
    result = target
    if database:
        staged = candidate.parent.parent / "ready"
        staged.mkdir(mode=0o700)
        os.link(candidate, staged / _DB)
        _publish_dir(staged, target)
        result = target / _DB
    else:
        os.link(candidate, result)
    if not candidate.samefile(result):
        raise CommandError("IBCMD_OUTPUT: publication not confirmed")
    return {"path": str(target), "bytes": info.st_size}


def create_file(conn, db_path):
    target = _path(db_path, new=True)
    with _workspace(target) as root:
        _run(conn, root, ("infobase", "create"))
        return _publish(root / "db" / _DB, target)


def _offline(source):
    # Absence of marker files is not an exclusive lock: operator must ensure downtime.
    if any(
        p.name.casefold() in ("1cv8.1cl", "1cv8.lck", "1cv8.1cd.cdn", "1cv8.cdn")
        for p in source.iterdir()
    ):
        raise SettingsError("IBCMD_BUSY: visible database lock; verify offline state")


def _unchanged(source, initial):
    try:
        final = source.lstat()
    except OSError:
        raise CommandError("IBCMD_SOURCE: source unavailable after snapshot") from None
    if not os.path.samestat(initial, final) or any(
        getattr(initial, k) != getattr(final, k)
        for k in ("st_size", "st_mtime_ns", "st_ctime_ns")
    ):
        raise CommandError("IBCMD_SOURCE: source changed after snapshot")


def _copy(source, private):
    try:
        initial = source.lstat()
        if not stat.S_ISREG(initial.st_mode) or not initial.st_size:
            raise SettingsError("IBCMD_SOURCE: expected nonempty regular file")
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(source, flags), "rb") as src:
            if not os.path.samestat(initial, os.fstat(src.fileno())):
                raise SettingsError("IBCMD_SOURCE: file changed before copy")
            with private.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            final = os.fstat(src.fileno())
    except OSError:
        raise SettingsError("IBCMD_SOURCE: cannot copy input") from None
    if (
        initial.st_mtime_ns != final.st_mtime_ns
        or initial.st_size != private.stat().st_size
    ):
        raise CommandError("IBCMD_SOURCE: input changed during copy")
    _unchanged(source, initial)
    return initial


def dump_file(conn, db_path, destination):
    source = _path(db_path)
    target = _path(destination, new=True, dt=True)
    if source in target.parents:
        raise SettingsError("IBCMD_PATH: dump outside source directory")
    with _workspace(target) as root:
        _offline(source)
        initial = _copy(source / _DB, root / "db" / _DB)
        candidate = root / "export.dt"
        _run(conn, root, ("infobase", "dump"), str(candidate))
        _offline(source)
        _unchanged(source / _DB, initial)
        return _publish(candidate, target, database=False)


def restore_file(conn, source, db_path):
    target = _path(db_path, new=True)
    backup = _path(source, dt=True)
    with _workspace(target) as root:
        private = root / "input.dt"
        initial = _copy(backup, private)
        _run(conn, root, ("infobase", "create"), f"--restore={private}")
        _unchanged(backup, initial)
        return _publish(root / "db" / _DB, target)


def _inventory(path, limit):
    ns = "{http://v8.1c.ru/8.3/xcf/dumpinfo}"
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        text = raw.decode("utf-8-sig")
        if len(raw) > limit or "<!DOCTYPE" in text or "\0" in text:
            raise ValueError
        root = ET.fromstring(text)
        if root.tag != ns + "ConfigDumpInfo":
            raise ValueError
        (versions,) = root.findall(ns + "ConfigVersions")
        if (
            len(root) == 1
            and root.attrib == {"format": "Hierarchical", "version": "2.21"}
            and not versions.attrib
            and len(versions) == 0
            and not "".join(root.itertext()).strip()
        ):
            return {"metadata_count": 0, "name": None, "id": None}
        rows = versions.findall(ns + "Metadata")
        (config,) = [
            r for r in rows if re.fullmatch(r"Configuration\.\w+", r.get("name", ""))
        ]
        name = config.get("name").split(".")[1]
        uid = str(UUID(config.get("id", "")))
        return {"name": name, "id": uid, "metadata_count": len(rows)}
    except (ValueError, ET.ParseError):
        raise CommandError(
            "IBCMD_CONFIG: invalid or oversized ConfigDumpInfo"
        ) from None


def config_info(conn, db_path):
    source = _path(db_path)
    with _workspace(source) as root:
        _offline(source)
        initial = _copy(source / _DB, root / "db" / _DB)
        xml = root / "ConfigDumpInfo.xml"
        command = ("config", "export", "info")
        try:
            _run(conn, root, command, f"--out={xml}")
        except transport.ExportDirectoryRequired:
            # 8.5.1 expects a directory. Only repeat this read on the offline copy.
            if os.path.lexists(xml):
                raise
            out = root / "inventory"
            out.mkdir()
            _run(conn, root, command, f"--out={out}")
            xml = out / xml.name
        _offline(source)
        _unchanged(source / _DB, initial)
        return _inventory(xml, conn.limit)
