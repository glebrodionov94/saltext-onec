"""Read-only inventory of conventional installation trees, never auto-select a build."""

import os
import re
from pathlib import Path

TOOLS = ("rac", "ras", "ibcmd", "ragent", "rmngr", "rphost")
VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){3}")


def roots():
    if os.name == "nt":
        return [
            Path(os.environ[key]) / "1cv8"
            for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)")
            if os.environ.get(key)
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
