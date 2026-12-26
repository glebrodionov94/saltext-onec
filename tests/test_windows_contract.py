"""Portable Windows contract checks. These do not emulate the native Salt loader."""

from pathlib import PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.onec.clients.rac import RacClient
from saltext.onec.utils import transport
from saltext.onec.utils.parser import rows


@pytest.mark.parametrize("encoding", ["cp866", "cp1251", "utf-8-sig", "utf-8"])
def test_encoded_stdout_and_literal_arguments(monkeypatch, encoding):
    uid = "abcdef01-1234-4321-8123-123456789abc"
    data = f'cluster : {uid}\r\nname : "Бухгалтерия: Казань"\r\n\r\n'
    root = "C:/Program Files/1cv8/8.5.4.2072/bin"
    opts = {
        "onec": {
            "bin_dir": root,
            "encoding": encoding,
            "ras": "worker.example.org:3645",
        }
    }
    monkeypatch.setattr(transport, "Path", PureWindowsPath)
    monkeypatch.setattr(transport, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(PureWindowsPath, "is_file", lambda _path: True, raising=False)
    capture = Mock(return_value=(0, data.encode(encoding), b""))
    monkeypatch.setattr(transport, "_capture", capture)
    client = RacClient(opts, {})
    arguments = ["cluster", "list"]
    assert rows(client.run(arguments), "cluster")[0] == [
        {"cluster": uid, "name": "Бухгалтерия: Казань"}
    ]
    assert capture.call_args.args[0] == [
        str(PureWindowsPath(root) / "rac.exe"),
        *arguments,
        "worker.example.org:3645",
    ]
    assert arguments == ["cluster", "list"]
    arg = "--name=Рабочая база %TEMP% " + chr(38) + " Тест"
    client.run(["cluster", "update", arg])
    assert capture.call_args.args[0][-2] == arg
    assert transport.connection(opts).binary("ibcmd").name == "ibcmd.exe"


@pytest.mark.parametrize(
    "bad",
    [
        "C:relative",
        "//server",
        "//host/share/1c/bin",
        "//?/C:/1cv8",
        "C:/1cv8/../bin",
        "/opt/1c",
        "relative",
        "",
    ],
)
def test_reject_relative_windows_paths(monkeypatch, bad):
    monkeypatch.setattr(transport, "Path", PureWindowsPath)
    with pytest.raises(transport.SettingsError):
        transport.connection({"onec": {"bin_dir": bad}})
