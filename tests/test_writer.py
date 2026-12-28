"""Exercise the local writer boundary against the OS, not a mock lock."""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from saltext.onec.clients import rac
from saltext.onec.modules import onec_cluster
from saltext.onec.utils.transport import SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
OLD = f"cluster : {C}\nname : old\ndata-version : abc"
NEW = f"cluster : {C}\nname : new\ndata-version : def"


def test_busy_execution_does_not_even_read(monkeypatch, tmp_path):
    monkeypatch.setattr(
        onec_cluster,
        "__opts__",
        {"cachedir": str(tmp_path), "onec": {"bin_dir": str(tmp_path)}},
    )
    spy = Mock(side_effect=[OLD, "", NEW])
    monkeypatch.setattr(rac, "run", spy)
    lock = tmp_path / "onec-writer.lock"
    lock.touch(mode=0o600)
    with lock.open("r+b") as handle:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(SettingsError, match="ONEC_BUSY"):
            onec_cluster.update(C, settings={"name": "new"}, test=False)
        spy.assert_not_called()
    assert (
        onec_cluster.update(C, settings={"name": "new"}, test=False)["name"]["new"]
        == "new"
    )


def _writers():
    import importlib
    import inspect
    import pkgutil

    import saltext.onec.modules as modules

    always = {
        "apply",
        "terminate",
        "disconnect",
        "create_file",
        "restore_file",
        "dump_file",
    }
    for item in pkgutil.iter_modules(modules.__path__):
        mod = importlib.import_module(modules.__name__ + "." + item.name)
        for name, fn in inspect.getmembers(mod, inspect.isfunction):
            sig = inspect.signature(fn)
            if not name.startswith("_") and (
                "test" in sig.parameters or name in always
            ):
                yield (
                    mod,
                    fn,
                    {
                        p.name: (False if p.name == "test" else None)
                        for p in sig.parameters.values()
                        if p.default == inspect.Parameter.empty or p.name == "test"
                    },
                )


def test_every_write_path_shares_guard(monkeypatch, tmp_path):
    from saltext.onec.utils.writer import writer

    opts = {"cachedir": str(tmp_path)}
    writers = list(_writers())
    assert len(writers) > 30
    missed = []
    with writer(opts):
        for mod, fn, params in writers:
            monkeypatch.setattr(mod, "__opts__", opts)
            if fn.__name__ in {"terminate", "disconnect"}:
                params = dict.fromkeys(params, C)
                params["confirm"] = C
            try:
                fn(**params)
            except (
                TypeError,
                AttributeError,
                ValueError,
                RuntimeError,
                KeyError,
            ) as exc:
                if "ONEC_BUSY" in str(exc):
                    continue
            missed.append((mod.__name__, fn.__name__))
    assert not missed, missed


@pytest.mark.parametrize("resource", ["cluster", "server"])
def test_held_writer_blocks_state_before_target_resolution(
    monkeypatch, tmp_path, resource
):
    from saltext.onec.states import onec_cluster as clusters
    from saltext.onec.states import onec_server as servers
    from saltext.onec.utils.writer import writer

    opts = {"cachedir": str(tmp_path), "test": False}
    lookup = Mock(return_value=[{"cluster": C}])
    state = clusters if resource == "cluster" else servers
    monkeypatch.setattr(state, "__opts__", opts)
    monkeypatch.setattr(state, "__salt__", {"onec_cluster.list": lookup})
    with writer(opts):
        if resource == "cluster":
            result = state.managed("label", settings={"name": "new"})
        else:
            result = state.managed(
                "worker", agent_port=1540, settings={"connections_limit": 18}
            )
        assert result["result"] is False and not result["changes"]
        assert "ONEC_BUSY" in result["comment"]
    lookup.assert_not_called()


def test_guard_during_readback_and_no_plan_artifacts(tmp_path, monkeypatch):
    from saltext.onec.modules import onec_health as health

    opts = {"cachedir": str(tmp_path), "onec": {"bin_dir": str(tmp_path)}}
    monkeypatch.setattr(health, "__opts__", opts, raising=False)
    monkeypatch.setattr(onec_cluster, "__opts__", opts)
    seen = []

    def run(*args, **kwargs):
        seen.append(health.writer_status()["busy"])
        return [OLD, OLD, "", NEW][len(seen) - 1]

    monkeypatch.setattr(rac, "run", run)
    assert health.writer_status() == {"scope": "cachedir", "busy": False}
    assert onec_cluster.update(C, settings={"name": "new"}, test=True)
    assert not list(tmp_path.iterdir())
    assert onec_cluster.update(C, settings={"name": "new"}, test=False)
    assert seen == [False, True, True, True]
    assert not health.writer_status()["busy"]
    assert (tmp_path / "onec-writer.lock").read_bytes() == b""


def test_crashed_process_releases_lock(tmp_path):
    from saltext.onec.utils.writer import writer

    code = """from saltext.onec.utils.writer import writer
import sys
with writer({'cachedir':sys.argv[1]}):
    print('held',flush=True)
    sys.stdin.readline()
"""
    with subprocess.Popen(
        [sys.executable, "-c", code, str(tmp_path)],
        stdout=subprocess.PIPE,
        stdin=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            assert proc.stdout.readline().strip() == "held"
            with (
                pytest.raises(SettingsError, match="ONEC_BUSY"),
                writer({"cachedir": str(tmp_path)}),
            ):
                pass
        finally:
            proc.kill()
            proc.wait(timeout=10)
    with writer({"cachedir": str(tmp_path)}):
        pass


def test_thread_contention_and_recovery_after_error(tmp_path):
    from saltext.onec.utils.writer import writer

    opts = {"cachedir": str(tmp_path)}

    def contender():
        with writer(opts):
            return True

    with ThreadPoolExecutor(1) as pool:
        with pytest.raises(RuntimeError, match="injected"), writer(opts):
            with pytest.raises(SettingsError, match="ONEC_BUSY"):
                pool.submit(contender).result(5)
            raise RuntimeError("injected")
        assert pool.submit(contender).result(5)


@pytest.mark.parametrize(
    "bad",
    [
        "symlink",
        "hardlink",
        "directory",
        "nonempty",
        "unsafe_mode",
        "fifo",
        "missing",
        "relative",
        "unsafe_parent",
    ],
)
def test_reject_unsafe_lock(tmp_path, bad):
    from saltext.onec.utils.writer import writer

    opts = {"cachedir": str(tmp_path)}
    target = tmp_path / "private"
    target.touch(mode=0o600)
    lock = tmp_path / "onec-writer.lock"
    if bad == "symlink":
        lock.symlink_to(target)
    elif bad == "hardlink":
        os.link(target, lock)
    elif bad == "directory":
        lock.mkdir()
    elif bad == "nonempty":
        lock.write_bytes(b"hidden")
    elif bad == "unsafe_mode":
        lock.touch()
        lock.chmod(0o666)
    elif bad == "fifo":
        os.mkfifo(lock)
    elif bad == "missing":
        opts = {}
    elif bad == "relative":
        opts["cachedir"] = "."
    elif bad == "unsafe_parent":
        tmp_path.chmod(0o777)
    with (
        pytest.raises(SettingsError, match="ONEC_LOCK_UNAVAILABLE") as err,
        writer(opts),
    ):
        pass
    assert "private" not in str(err.value).split("cachedir")[-1] and str(
        tmp_path
    ) not in str(err.value)
    assert target.stat().st_size == 0
    if bad == "nonempty":
        assert lock.read_bytes() == b"hidden"


def test_state_exec_handoff_is_single_use(monkeypatch, tmp_path):
    from saltext.onec.utils.writer import state_call, writer

    opts = {"cachedir": str(tmp_path), "test": False}

    def execution():
        with writer(opts):
            with pytest.raises(SettingsError, match="ONEC_BUSY"), writer(opts):
                pass
        with pytest.raises(SettingsError, match="ONEC_BUSY"), writer(opts):
            pass
        return True

    assert state_call(opts, "resource", execution) is True
    with writer(opts):
        pass


@pytest.mark.parametrize("bad_test", [0, 1, None, "false", "true"])
def test_malformed_test_flag_never_enters_worker(monkeypatch, tmp_path, bad_test):
    from saltext.onec.utils.writer import state_call

    opts = {"cachedir": str(tmp_path), "test": bad_test}
    spy = Mock()
    result = state_call(opts, "boom", spy)
    assert result["result"] is False and "INPUT_INVALID" in result["comment"]
    spy.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_windows_contention_contract(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from saltext.onec.utils import writer as boundary

    stub = Mock()
    stub.LK_NBLCK = 2
    monkeypatch.setitem(sys.modules, "msvcrt", stub)
    monkeypatch.setattr(
        boundary,
        "os",
        SimpleNamespace(
            name="nt",
            O_RDWR=os.O_RDWR,
            O_CREAT=os.O_CREAT,
            open=os.open,
            close=os.close,
            fstat=os.fstat,
            path=os.path,
        ),
    )
    path = tmp_path / "lock"
    # Supply the Windows-specific file metadata not provided by a Linux stat.
    original = type(path).lstat

    def as_windows(info):
        return SimpleNamespace(
            st_mode=info.st_mode,
            st_file_attributes=0,
            st_nlink=info.st_nlink,
            st_size=info.st_size,
            st_dev=info.st_dev,
            st_ino=info.st_ino,
        )

    monkeypatch.setattr(type(path), "lstat", lambda self: as_windows(original(self)))
    monkeypatch.setattr(boundary.os, "fstat", lambda fd: as_windows(os.fstat(fd)))
    fd = boundary._acquire(path, True)
    try:
        stub.locking.assert_called_once_with(fd, 2, 1)
    finally:
        os.close(fd)
    stub.locking.side_effect = PermissionError(13, "sensitive")
    with pytest.raises(SettingsError, match="ONEC_BUSY") as err:
        boundary._acquire(path, False)
    assert "sensitive" not in str(err.value)
