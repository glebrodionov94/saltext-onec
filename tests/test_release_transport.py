"""Bound exceptional paths, not just normal process exit."""

import sys
import time
from unittest.mock import patch

import pytest

from saltext.onec.utils import transport as t


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX process groups")
@pytest.mark.parametrize(
    "action,code",
    [
        ("time.sleep(2)", "TIMEOUT"),
        ("pass", "TIMEOUT"),
        ("print('X'*100000)", "OUTPUT_LIMIT"),
    ],
)
def test_failed_command_cancels_descendant(tmp_path, action, code):
    marker = tmp_path / "late-write"
    child = (
        f"import pathlib,time; time.sleep(0.8);pathlib.Path({str(marker)!r}).touch()"
    )
    script = f"import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',{child!r}]);{action}"
    conn = t.connection(
        {"onec": {"bin_dir": str(tmp_path), "timeout": 0.4, "max_output_bytes": 1024}}
    )
    with pytest.raises((t.CommandError, t.subprocess.TimeoutExpired)) as failure:
        t._capture([sys.executable, "-c", script], conn, "RAC")
    if isinstance(failure.value, t.CommandError):
        assert code in str(failure.value)
    time.sleep(1)
    assert not marker.exists(), "Descendant wrote after command failure"


@pytest.mark.parametrize(
    "text", ["Access denied", "Недостаточно прав для выполнения операции"]
)
def test_safe_denial(text):
    failure = t._failure("rac", text + " do-not-echo")
    assert "RAC_ACCESS_DENIED" in str(failure) and "do-not-echo" not in str(failure)


@pytest.mark.parametrize("out", [b"", b"cluster : private"])
def test_rac_stderr_does_not_authorize_inventory(tmp_path, out):
    (tmp_path / "rac").touch()
    conn = t.connection({"onec": {"bin_dir": str(tmp_path)}})
    with (
        patch.object(t, "_capture", return_value=(0, out, b"partial private")),
        pytest.raises(t.CommandError, match="RAC_STDERR") as err,
    ):
        t.run(conn, "rac", ["cluster", "list"])
    assert "private" not in str(err.value)


def test_permission_refusal_not_caught_as_lost_ack():
    assert isinstance(t._failure("rac", "Access denied"), t.SettingsError)


@pytest.mark.parametrize(
    "mode", ["cluster", "server", "service-setting-cluster", "service-setting-server"]
)
def test_other_create_diagnostics_are_not_lost_ack(tmp_path, mode):
    (tmp_path / "rac").touch()
    conn = t.connection({"onec": {"bin_dir": str(tmp_path)}})
    with (
        patch.object(
            t, "_capture", return_value=(0, b"private uuid reply", b"warning")
        ),
        pytest.raises(t.SettingsError, match="RAC_UNCONFIRMED.*RAC_STDERR") as err,
    ):
        t.run(conn, "rac", [mode, "insert", "localhost:1"])
    assert "private" not in str(err.value)
