"""Read-only inventory of conventional installation trees, never auto-select a build."""

import os
import re
import stat
from pathlib import Path

TOOLS = ("rac", "ras", "ibcmd", "ragent", "rmngr", "rphost")
VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){3}")


def roots():
    if os.name == "nt":
        # Environment overrides (including ProgramW6432) are not trust anchors.
        import ctypes

        buffer = ctypes.create_unicode_buffer(261)
        size = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buffer, len(buffer))
        drive = Path(buffer.value).drive
        if not 0 < size < len(buffer) or not re.fullmatch("[A-Za-z]:", drive):
            raise OSError
        return [
            Path(drive + "/") / name / "1cv8"
            for name in ("Program Files", "Program Files (x86)")
        ]
    return [Path("/opt/1cv8") / arch for arch in ("x86_64", "i386", "aarch64")]


def scan(directories, windows):
    found = []
    for directory in dict.fromkeys(directories):
        if not directory.is_dir():
            continue
        for folder in sorted(directory.iterdir()):
            if not VERSION.fullmatch(folder.name) or not folder.is_dir():
                continue
            bin_dir = folder / "bin" if windows else folder
            names = [
                tool
                for tool in TOOLS
                if (bin_dir / (tool + (".exe" if windows else ""))).is_file()
            ]
            if names:
                found.append(
                    {"version": folder.name, "bin_dir": str(bin_dir), "tools": names}
                )
    return sorted(
        found, key=lambda row: tuple(map(int, row["version"].split("."))), reverse=True
    )


def _trusted(path, *, executable=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise PermissionError
    if os.name == "nt":
        return stat.S_ISREG(info.st_mode) if executable else stat.S_ISDIR(info.st_mode)
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PermissionError
    if executable:
        return (
            stat.S_ISREG(info.st_mode)
            and bool(info.st_mode & 0o111)
            and os.access(path, os.X_OK)
        )
    return stat.S_ISDIR(info.st_mode)


def _candidates(tool, version, bin_dir):
    # Check ancestors top-down before listing or descending into any directory.
    windows = os.name == "nt"
    filename = tool + ".exe" if windows else tool
    if bin_dir is not None:
        if windows:
            bin_dir = bin_dir.replace("/", "\\").lower()
            if not re.fullmatch(r"[a-z]:\\[^:]+", bin_dir):
                return
        requested = Path(bin_dir)
        version = requested.parent.name if windows else requested.name
        if not VERSION.fullmatch(version):
            return
    for root in dict.fromkeys(roots()):
        if bin_dir is not None:
            expected = root / version / "bin" if windows else root / version
            if bin_dir != (str(expected).lower() if windows else str(expected)):
                continue
        if not root.is_absolute() or not all(
            _trusted(p) for p in (*reversed(root.parents), root)
        ):
            continue
        folders = [root / version] if version is not None else root.iterdir()
        for folder in folders:
            if not VERSION.fullmatch(folder.name) or not _trusted(folder):
                continue
            directory = folder / "bin" if windows else folder
            if windows and not _trusted(directory):
                continue
            if _trusted(directory / filename, executable=True):
                yield directory


def select(tool, platform_version=None, bin_dir=None):
    """Return the directory of a single installation containing the requested tool."""
    from .transport import SettingsError

    if not isinstance(tool, str) or tool not in TOOLS:
        raise SettingsError("TOOL_INVALID: unsupported 1C tool")
    if platform_version is not None and (
        bin_dir is not None
        or not isinstance(platform_version, str)
        or not VERSION.fullmatch(platform_version)
    ):
        raise SettingsError(
            "PLATFORM_INVALID: specify an exact platform_version or bin_dir"
        )
    if bin_dir is not None and (
        not isinstance(bin_dir, str) or not bin_dir.isprintable()
    ):
        raise SettingsError(
            "PLATFORM_INVALID: expected a conventional absolute bin_dir"
        )
    try:
        matches = list(_candidates(tool, platform_version, bin_dir))
    except OSError:
        raise SettingsError(
            "PLATFORM_IO: cannot verify trusted platform installation"
        ) from None
    if not matches:
        raise SettingsError(
            "PLATFORM_NOT_FOUND: no installation with the requested tool"
        )
    if len(matches) != 1:
        raise SettingsError("PLATFORM_AMBIGUOUS: specify an exact installation")
    return matches[0]
