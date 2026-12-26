"""Opt-in disposable Linux test. Do not use a real database or host network."""

import hashlib
import os
import socket
import tempfile
from pathlib import Path

from saltext.onec.modules import onec_ibcmd as api
from saltext.onec.utils.transport import SettingsError


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while data := stream.read(1024 * 1024):
            value.update(data)
    return value.digest()


def main():
    if not __debug__ or os.getuid() == 0 or os.environ.get("ONEC_DISPOSABLE") != "yes":
        raise SystemExit("Requires non-root disposable test unit and assertions")
    if socket.if_nameindex() != [(1, "lo")] or os.stat(
        "/proc/self/ns/net"
    ).st_ino == int(os.environ["ONEC_HOST_NETNS"]):
        raise SystemExit("Private network required")
    os.umask(0o077)
    api.__opts__ = {"onec": {"bin_dir": os.environ["ONEC_BIN"]}}
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        os.chdir(work)
        os.environ.update(HOME=work, TMPDIR=work)
        root = Path(work)
        api.__opts__["cachedir"] = work
        db = root / "source"
        dt = root / "export.dt"
        dest = root / "restored"
        print("create", api.create_file(str(db)), flush=True)
        before = digest(db / "1Cv8.1CD")
        print("dump", api.dump_file(str(db), str(dt)), flush=True)
        backup = digest(dt)
        print("restore", api.restore_file(str(dt), str(dest)), flush=True)
        after = digest(dest / "1Cv8.1CD")
        try:
            api.restore_file(str(dt), str(dest))
        except SettingsError as exc:
            assert "IBCMD_EXISTS" in str(exc)
        else:
            raise AssertionError("Existing database accepted")
        print("redump", api.dump_file(str(dest), str(root / "second.dt")), flush=True)
        assert backup == digest(dt)
        assert before == digest(db / "1Cv8.1CD")
        assert after == digest(dest / "1Cv8.1CD")
        print("DT roundtrip OK", flush=True)
        assert api.config_info(str(db)) == api.config_info(str(dest))
        print("ConfigDumpInfo OK", flush=True)
        os.chdir("/")


if __name__ == "__main__":
    main()
