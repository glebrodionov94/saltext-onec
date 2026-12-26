"""Never infer unversioned-write support from a release family or one endpoint."""

from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from saltext.onec.clients import plain_build
from saltext.onec.utils.transport import CommandError

LIN = "8.3.27.1559"
WIN = "8.5.1.1423"


@pytest.mark.parametrize("platform,version", [("linux", LIN), ("win32", WIN)])
def test_exact_pair_only(monkeypatch, platform, version):
    monkeypatch.setattr(plain_build, "sys", SimpleNamespace(platform=platform))
    client = Mock()
    client.run.side_effect = [version + "\r\n", version + "\n"]
    assert plain_build.qualified_build(client) == version
    assert client.run.call_args_list == [
        call(["--version"]),
        call(["agent", "version"]),
    ]


@pytest.mark.parametrize(
    "platform,rac,agent",
    [
        ("linux", WIN, WIN),
        ("win32", LIN, LIN),
        ("darwin", WIN, WIN),
        ("win32", WIN, LIN),
        ("linux", LIN, WIN),
        ("win32", WIN, WIN + "0"),
        ("win32", WIN + "0", WIN),
        ("linux", "", LIN),
        ("win32", WIN, WIN + "\nextra"),
    ],
)
def test_refuse_unverified_pair(monkeypatch, platform, rac, agent):
    monkeypatch.setattr(plain_build, "sys", SimpleNamespace(platform=platform))
    client = Mock()
    client.run.side_effect = [rac, agent]
    assert plain_build.qualified_build(client) is None
    assert client.run.call_count <= 2


@pytest.mark.parametrize("first", [True, False])
def test_version_errors_are_not_downgraded(monkeypatch, first):
    monkeypatch.setattr(plain_build, "sys", SimpleNamespace(platform="win32"))
    client = Mock()
    client.run.side_effect = ([] if first else [WIN]) + [
        CommandError("RAC_TIMEOUT: probe")
    ]
    with pytest.raises(CommandError, match="RAC_TIMEOUT"):
        plain_build.qualified_build(client)
    assert client.run.call_count == (1 if first else 2)
