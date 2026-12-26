"""Selection uses fixture trees only; no installed tools are run."""

import ctypes
import stat
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest

from saltext.onec.utils import discovery
from saltext.onec.utils.transport import SettingsError

BUILD = "8.5.4.2072"


@pytest.fixture
def roots(tmp_path, monkeypatch):
    paths = [tmp_path / "1cv8" / arch for arch in ("x86_64", "i386", "aarch64")]
    monkeypatch.setattr(discovery, "roots", lambda: paths)
    # Model a root-owned installation, including secure parents above the fixture.
    lstat = Path.lstat

    def root_owned(path):
        info = lstat(path)
        mode = info.st_mode & ~0o022 if path in tmp_path.parents else info.st_mode
        return SimpleNamespace(st_mode=mode, st_uid=0)

    monkeypatch.setattr(Path, "lstat", root_owned)
    return paths


def install(root, build=BUILD, tool="rac"):
    directory = root / build
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / tool
    binary.touch()
    binary.chmod(0o755)
    return directory


def test_select_only_installation_with_requested_tool(roots):
    directory = install(roots[0])
    install(roots[1], tool="ibcmd")
    install(roots[2], "latest")
    assert discovery.select("rac") == directory
    assert isinstance(discovery.select("rac"), Path)
    with pytest.raises(SettingsError, match="PLATFORM_NOT_FOUND"):
        discovery.select("ras")


def test_ambiguity_requires_exact_selector(roots):
    first = install(roots[0])
    install(roots[1], "8.5.4.2073")
    with pytest.raises(SettingsError, match="PLATFORM_AMBIGUOUS"):
        discovery.select("rac")
    assert discovery.select("rac", platform_version=BUILD) == first
    install(roots[1])
    with pytest.raises(SettingsError, match="PLATFORM_AMBIGUOUS"):
        discovery.select("rac", platform_version=BUILD)
    assert discovery.select("rac", bin_dir=str(first)) == first
    with pytest.raises(SettingsError, match="PLATFORM_NOT_FOUND"):
        discovery.select("rac", platform_version="1.2.3.4")


@pytest.mark.parametrize(
    "value", ["", "latest", "8.5", BUILD + "\n", "/secret", 1, False, []]
)
def test_invalid_selectors(roots, value):
    first = install(roots[0])
    with pytest.raises(SettingsError, match="TOOL_INVALID"):
        discovery.select(value)
    with pytest.raises(SettingsError, match="PLATFORM_INVALID"):
        discovery.select("rac", platform_version=value)
    with pytest.raises(SettingsError):
        discovery.select("rac", bin_dir=value)
    with pytest.raises(SettingsError, match="PLATFORM_INVALID"):
        discovery.select("rac", platform_version=BUILD, bin_dir=str(first))


def test_explicit_directory_must_match_exactly(roots, tmp_path):
    directory = install(roots[0])
    outside = install(tmp_path / "secret")
    for value in (
        str(outside),
        str(directory / "rac"),
        str(directory) + "/.",
        str(directory / ".." / BUILD),
    ):
        with pytest.raises(SettingsError) as error:
            discovery.select("rac", bin_dir=value)
        assert "secret" not in str(error.value)


@pytest.mark.parametrize("part", ["vendor", "arch", "version", "tool"])
@pytest.mark.parametrize("fault", ["group", "world", "link", "owner"])
def test_reject_unsafe_component(roots, part, fault, monkeypatch):
    directory = install(roots[0])
    target = {
        "vendor": roots[0].parent,
        "arch": roots[0],
        "version": directory,
        "tool": directory / "rac",
    }[part]
    if fault == "link":
        original = target.rename(target.with_name("original"))
        target.symlink_to(original)
    elif fault == "owner":
        lstat = Path.lstat

        def untrusted(path):
            info = lstat(path)
            if path == target:
                info.st_uid = 65534
            return info

        monkeypatch.setattr(Path, "lstat", untrusted)
    else:
        target.chmod(0o775 if fault == "group" else 0o757)
    with pytest.raises(SettingsError):
        discovery.select("rac", bin_dir=str(directory))
    with pytest.raises(SettingsError):
        discovery.select("rac")


def test_require_executable(roots):
    directory = install(roots[0])
    (directory / "rac").chmod(0o644)
    with pytest.raises(SettingsError):
        discovery.select("rac")


def test_unreadable_root_cannot_hide_ambiguity(roots, monkeypatch):
    install(roots[0])
    install(roots[1])
    iterdir = Path.iterdir

    def denied(path):
        if path == roots[1]:
            raise PermissionError("secret")
        return iterdir(path)

    monkeypatch.setattr(Path, "iterdir", denied)
    with pytest.raises(SettingsError, match="PLATFORM_IO") as error:
        discovery.select("rac")
    assert "secret" not in str(error.value)


@pytest.fixture
def windows(monkeypatch):
    # A drive-qualified filesystem; no Win32 paths are opened on the test host.
    root = PureWindowsPath(r"C:\Program Files\1cv8")
    directory = root / BUILD / "bin"
    binary = directory / "rac.exe"
    nodes = {
        p: SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0)
        for p in binary.parents
    }
    nodes[binary] = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0)

    def lstat(path):
        if path not in nodes:
            raise FileNotFoundError
        return nodes[path]

    def iterdir(path):
        return (p for p in nodes if p != path and p.parent == path)

    def system_directory(buffer, size):
        buffer.value = r"C:\Windows"
        return len(buffer.value)

    kernel = SimpleNamespace(GetSystemWindowsDirectoryW=system_directory)
    monkeypatch.setattr(
        ctypes, "windll", SimpleNamespace(kernel32=kernel), raising=False
    )
    monkeypatch.setattr(PureWindowsPath, "lstat", lstat, raising=False)
    monkeypatch.setattr(PureWindowsPath, "iterdir", iterdir, raising=False)
    monkeypatch.setattr(discovery, "Path", PureWindowsPath)
    monkeypatch.setattr(
        discovery,
        "os",
        SimpleNamespace(
            name="nt",
            environ={
                "ProgramFiles": r"C:\Users\secret",
                "ProgramW6432": r"\\server\share",
                "ProgramFiles(x86)": r"D:\Program Files (x86)",
            },
        ),
    )
    return nodes, directory


def test_windows_ignores_environment_and_requires_bin_exe(windows):
    nodes, directory = windows
    assert discovery.roots() == [
        directory.parent.parent,
        PureWindowsPath(r"C:\Program Files (x86)\1cv8"),
    ]
    assert discovery.select("rac") == directory
    assert discovery.select("rac", bin_dir=directory.as_posix().lower()) == directory
    nodes[directory / "rac"] = nodes.pop(directory / "rac.exe")
    with pytest.raises(SettingsError, match="PLATFORM_NOT_FOUND"):
        discovery.select("rac")


@pytest.mark.parametrize("part", ["program", "version", "bin", "exe"])
def test_windows_reject_reparse(windows, part):
    nodes, directory = windows
    target = {
        "program": directory.parents[2],
        "version": directory.parent,
        "bin": directory,
        "exe": directory / "rac.exe",
    }[part]
    nodes[target].st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
    with pytest.raises(SettingsError):
        discovery.select("rac")


def test_windows_no_network_device_or_stream_paths(windows):
    _, directory = windows
    for value in (
        r"\\server\share\secret",
        r"\\?\C:\secret",
        str(directory) + ":secret",
        r"C:secret",
        str(directory / "rac.exe"),
    ):
        with pytest.raises(SettingsError) as error:
            discovery.select("rac", bin_dir=value)
        assert "secret" not in str(error.value)


def test_exact_path_ignores_unrelated_unsafe_architecture(roots):
    directory = install(roots[0])
    roots[1].symlink_to(roots[0])
    assert discovery.select("rac", bin_dir=str(directory)) == directory
    with pytest.raises(SettingsError):
        discovery.select("rac", bin_dir=str(roots[1] / BUILD))
