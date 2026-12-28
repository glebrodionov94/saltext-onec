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
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

_DB = "1Cv8.1CD"


def _redirected(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _plain_directory(path):
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and not _redirected(info)


def _reserved_windows_name(part):
    # Win32 device names remain reserved with extensions; ':' selects a stream.
    stem = part.partition(".")[0].rstrip(" ").upper()
    return (
        part.endswith((".", " "))
        or any(c in part for c in ":<>|?*")
        or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
        or re.fullmatch("(?:COM|LPT)[1-9¹²³]", stem) is not None
    )


def _input_path(value, *, dt=False):
    if not isinstance(value, str) or not value.isprintable() or '"' in value:
        raise InvocationError("IBCMD_PATH: expected local path")
    path = Path(value)
    if (
        not path.is_absolute()
        or value.startswith(("//", "\\"))
        or (os.name != "nt" and "\\" in value)
        or (
            os.name == "nt"
            and (
                not re.fullmatch("[A-Za-z]:", path.drive)
                or any(_reserved_windows_name(part) for part in path.parts[1:])
            )
        )
        or not path.name
        or ".." in path.parts
        or (dt and (path.suffix.lower() != ".dt" or not value.endswith(path.name)))
    ):
        raise InvocationError("IBCMD_PATH: expected absolute database or DT path")
    return path


def _dump_paths(db_path, destination):
    source = _input_path(db_path)
    target = _input_path(destination, dt=True)
    if source in target.parents or target == source:
        raise InvocationError("IBCMD_PATH: dump outside source directory")


def _path(value, *, new=False, dt=False):
    path = _input_path(value, dt=dt)
    try:
        if not all(_plain_directory(p) for p in reversed(path.parents)) or (
            path.parent.resolve(strict=True) != path.parent
        ):
            raise SettingsError("IBCMD_PATH: unsafe parent")
        try:
            info = path.lstat()
        except FileNotFoundError:
            if new:
                return path
            raise
        if _redirected(info):
            raise SettingsError("IBCMD_PATH: unsafe path")
        if new:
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


def _single_output(info):
    return (
        not _redirected(info)
        and stat.S_ISREG(info.st_mode)
        and info.st_size > 0
        and info.st_nlink == 1
    )


def _publish(candidate, target, *, database=True):
    if not _plain_directory(candidate.parent):
        raise CommandError("IBCMD_OUTPUT: unsafe output directory")
    info = candidate.lstat()
    if not _single_output(info):
        raise CommandError("IBCMD_OUTPUT: expected nonempty file")
    candidate.chmod(0o600)
    result = target
    if database:
        staged = candidate.parent.parent / "ready"
        staged.mkdir(mode=0o700)
        os.link(candidate, staged / _DB)
        directory = staged.lstat()
        _publish_dir(staged, target)
        if (
            not _plain_directory(target)
            or not os.path.samestat(directory, target.lstat())
            or any(p.name != _DB for p in target.iterdir())
        ):
            raise CommandError("IBCMD_OUTPUT: database directory not confirmed")
        result = target / _DB
    else:
        os.link(candidate, result)
    # Until workspace cleanup exactly two names must refer to the original file.
    for path in (candidate, result):
        current = path.lstat()
        if (
            _redirected(current)
            or not os.path.samestat(info, current)
            or current.st_size != info.st_size
            or current.st_mtime_ns != info.st_mtime_ns
            or current.st_nlink != 2
        ):
            raise CommandError("IBCMD_OUTPUT: publication not confirmed")
    return {"path": str(target), "bytes": info.st_size}


def create_file(conn, db_path):
    target = _path(db_path, new=True)
    with _workspace(target) as root:
        _run(conn, root, ("infobase", "create"))
        return _publish(root / "db" / _DB, target)


def _offline(source):
    if not _plain_directory(source):
        raise SettingsError("IBCMD_SOURCE: unsafe database directory")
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
    if (
        _redirected(final)
        or not os.path.samestat(initial, final)
        or any(
            getattr(initial, k) != getattr(final, k)
            for k in ("st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
        )
    ):
        raise CommandError("IBCMD_SOURCE: source changed after snapshot")


def _open_read(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.fdopen(os.open(path, flags), "rb")


def _copy(source, private):
    try:
        initial = source.lstat()
        if (
            _redirected(initial)
            or not stat.S_ISREG(initial.st_mode)
            or not initial.st_size
        ):
            raise SettingsError("IBCMD_SOURCE: expected nonempty regular file")
        if source.name == _DB and initial.st_nlink != 1:
            raise SettingsError(
                "IBCMD_SOURCE: database may have another lock directory"
            )
        with _open_read(source) as src:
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


def _snapshot(source, root):
    _offline(source)
    initial = _copy(source / _DB, root / "db" / _DB)
    _offline(source)
    return initial


def dump_file(conn, db_path, destination):
    _dump_paths(db_path, destination)
    source = _path(db_path)
    target = _path(destination, new=True, dt=True)
    with _workspace(target) as root:
        initial = _snapshot(source, root)
        candidate = root / "export.dt"
        _run(conn, root, ("infobase", "dump"), str(candidate))
        _offline(source)
        _unchanged(source / _DB, initial)
        return _publish(candidate, target, database=False)


def restore_file(conn, source, db_path):
    _input_path(source, dt=True)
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
        if not _plain_directory(path.parent):
            raise ValueError
        info = path.lstat()
        if not _single_output(info) or info.st_size > limit:
            raise ValueError
        with _open_read(path) as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise ValueError
            raw = stream.read(limit + 1)
        final = path.lstat()
        if (
            not _single_output(final)
            or not os.path.samestat(info, final)
            or len(raw) != info.st_size
            or final.st_size != info.st_size
            or final.st_mtime_ns != info.st_mtime_ns
        ):
            raise ValueError
        text = raw.decode("utf-8-sig")
        if len(raw) > limit or "<!DOCTYPE" in text or "\0" in text:
            raise ValueError
        root = ET.fromstring(text)
        if (
            root.tag != ns + "ConfigDumpInfo"
            or len(root) != 1
            or root.get("format", "Hierarchical") != "Hierarchical"
            or not re.fullmatch("[0-9]+[.][0-9]+", root.get("version", ""))
            or any(t.strip() for t in root.itertext())
        ):
            raise ValueError
        (versions,) = root.findall(ns + "ConfigVersions")
        if (
            root.attrib
            in (
                {"format": "Hierarchical", "version": "2.20"},
                {"format": "Hierarchical", "version": "2.21"},
            )
            and not versions.attrib
            and len(versions) == 0
        ):
            return {"metadata_count": 0, "name": None, "id": None}
        rows = list(versions)
        if any(
            row.tag != ns + "Metadata" or not row.get("name", "").strip()
            for row in rows
        ):
            raise ValueError
        (config,) = [
            r for r in rows if re.fullmatch(r"Configuration\.\w+", r.get("name", ""))
        ]
        name = config.get("name").split(".")[1]
        raw_id = config.get("id", "")
        uid = str(UUID(raw_id))
        if raw_id.lower() != uid:
            raise ValueError
        return {"name": name, "id": uid, "metadata_count": len(rows)}
    except (ValueError, ET.ParseError):
        raise CommandError(
            "IBCMD_CONFIG: invalid or oversized ConfigDumpInfo"
        ) from None


def config_info(conn, db_path):
    source = _path(db_path)
    with _workspace(source) as root:
        initial = _snapshot(source, root)
        xml = root / "ConfigDumpInfo.xml"
        command = ("config", "export", "info")
        try:
            _run(conn, root, command, f"--out={xml}")
        except transport.ExportDirectoryRequired:
            # 8.3.27 and 8.5.1 expect a directory. Only repeat this read on the offline copy.
            if os.path.lexists(xml):
                raise
            out = root / "inventory"
            out.mkdir()
            _run(conn, root, command, f"--out={out}")
            xml = out / xml.name
        _offline(source)
        _unchanged(source / _DB, initial)
        return _inventory(xml, conn.limit)
