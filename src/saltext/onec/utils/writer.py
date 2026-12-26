"""One nonblocking writer per trusted local Salt cache. Never unlink the inode."""

import errno
import os
import stat
import threading
from contextlib import contextmanager
from pathlib import Path

from .errors import (
    InvocationError,
    SaltCommandError,
    SaltInputError,
    SettingsError,
    diagnostic,
)

_handoff = threading.local()
_BUSY = (
    "ONEC_BUSY: another local 1C operation holds the writer lock; no write attempted"
)
_UNSAFE = (
    "ONEC_LOCK_UNAVAILABLE: check the private local Salt cachedir and lock permissions"
)


class _Busy(SettingsError):
    """Lock was known to be held; distinguish from broken lock setup."""


def status(opts):
    try:
        fd = _acquire(_path(opts), False)
    except _Busy:
        return {"scope": "cachedir", "busy": True}
    if fd is not None:
        os.close(fd)
    return {"scope": "cachedir", "busy": False}


def _path(opts):
    root = opts.get("cachedir")
    if not isinstance(root, str) or not root or not root.isprintable():
        raise SettingsError(_UNSAFE)
    directory = Path(root)
    if (
        not directory.is_absolute()
        or ".." in directory.parts
        or (os.name == "nt" and len(directory.drive) != 2)
    ):
        raise SettingsError(_UNSAFE)
    return directory / "onec-writer.lock"


def _verify(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 0:
        raise SettingsError(_UNSAFE)
    if os.name == "nt":
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise SettingsError(_UNSAFE)
    elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SettingsError(_UNSAFE)


def _acquire(path, create):
    flags = os.O_RDWR | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT
    fd = None
    try:
        parent = path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or (
                os.name != "nt"
                and (parent.st_uid != os.geteuid() or parent.st_mode & 0o022)
            )
            or (
                os.name == "nt"
                and parent.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            )
        ):
            raise SettingsError(_UNSAFE)
        try:
            _verify(path.lstat())
        except FileNotFoundError:
            if not create:
                return None
        fd = os.open(path, flags, 0o600)
        info = os.fstat(fd)
        _verify(info)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise _Busy(_BUSY) from None
            raise
        if not os.path.samestat(info, path.lstat()):
            raise SettingsError(_UNSAFE)
        result, fd = fd, None
        return result
    except (ValueError, OSError) as exc:
        if isinstance(exc, SettingsError):
            raise
        raise SettingsError(_UNSAFE) from None
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def writer(opts, test=False):
    if type(test) is not bool:
        raise InvocationError("INPUT_INVALID: test must be boolean")
    if test:
        yield
        return
    path = _path(opts)
    if getattr(_handoff, "key", None) == (os.getpid(), path):
        _handoff.key = None
        yield
        return
    fd = _acquire(path, True)
    try:
        yield
    finally:
        os.close(fd)


def state_call(opts, name, invoke):
    """Lock before discovery and permit exactly one nested execution on this thread."""
    test = opts.get("test", True)
    try:
        with writer(opts, test):
            if test:
                return invoke()
            _handoff.key = (os.getpid(), _path(opts))
            try:
                return invoke()
            finally:
                _handoff.key = None
    except (SaltCommandError, SaltInputError) as exc:
        return {
            "result": False,
            "name": name,
            "changes": {},
            "comment": diagnostic(exc),
        }
