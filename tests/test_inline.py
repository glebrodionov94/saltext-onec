"""Exercise connection selection across execution and state boundaries without RAC."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import rac
from saltext.onec.modules import onec, onec_cluster, onec_server
from saltext.onec.states import onec_cluster as clusters
from saltext.onec.states import onec_server as servers
from saltext.onec.utils import discovery, transport

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
BUILD = "8.5.4.2072"


@pytest.fixture
def choose(private_minion, monkeypatch, tmp_path):
    chooser = Mock(return_value=tmp_path)
    monkeypatch.setattr(discovery, "select", chooser, raising=False)
    return chooser


def test_explicit_and_implicit_calls(choose, monkeypatch):
    seen = []

    def run(cfg, tool, args):
        seen.append((cfg, tool, args))
        return ""

    monkeypatch.setattr(rac, "run", run)
    assert onec_cluster.list_() == []
    assert seen[-1][2] == ["cluster", "list", "localhost:1545"]
    assert seen[-1][0].limit == 8388608 and seen[-1][0].timeout == 60
    opts = {
        "onec": {
            "bin_dir": str(choose.return_value),
            "ras": "configured:1234",
            "timeout": 17,
        }
    }
    monkeypatch.setattr(onec_cluster, "__opts__", opts)
    user = dict(
        ras="custom:1545",
        platform_version=BUILD,
        encoding="cp866",
        max_output_bytes=2048,
    )
    initial = user.copy()
    onec_cluster.list_(connection=user)
    assert seen[-1][2][-1] == "custom:1545"
    assert seen[-1][0] == transport.Connection(
        choose.return_value, "custom:1545", 60, "cp866", 2048
    )
    assert user == initial
    onec_cluster.list_(connection={})
    assert seen[-1][2][-1] == "localhost:1545"
    onec_cluster.list_()
    assert seen[-1][2][-1] == "configured:1234" and seen[-1][0].timeout == 17
    assert choose.call_count == 3


@pytest.mark.parametrize(
    "params",
    [
        {"connection": {}, "profile": "prod"},
        {"profile": "absent"},
        {"profile": {}},
        {"connection": False},
        {"connection": []},
        {"connection": "bad"},
        *(
            {"connection": {key: val}}
            for key, val in [
                ("password", "NEVER_ECHO"),
                ("ras", "-bad:1545"),
                ("timeout", False),
                ("ras", "a:65536"),
                ("timeout", float("nan")),
                ("encoding", "auto"),
                ("max_output_bytes", 0),
                ("platform_version", None),
                ("bin_dir", None),
                ("auth", "NEVER_ECHO"),
            ]
        ),
    ],
)
def test_bad_selection(params, choose, monkeypatch):
    monkeypatch.setattr(rac, "run", lambda *_: pytest.fail("unexpected launch"))
    with pytest.raises(transport.InvocationError) as err:
        onec_cluster.list_(**params)
    assert "NEVER_ECHO" not in str(err.value)


@pytest.mark.parametrize("selection", [None, {"ras": "new:1545", "timeout": 7}])
def test_state_one_selection_through_write(choose, selection, monkeypatch):
    seen = []
    endpoint = (selection or {}).get("ras", "localhost:1545")
    listing = ["cluster", "list", endpoint]
    info = ["cluster", "info", "--cluster=" + C, "--get-data-version", endpoint]
    update = [
        "cluster",
        "update",
        "--cluster=" + C,
        "--data-version=abc",
        "--name=new",
        endpoint,
    ]
    old = f"cluster : {C}\nname : old\n"
    new = f"cluster : {C}\nname : new\n"
    replies = iter(
        [
            (listing, old),
            (info, old + "data-version : abc\n"),
            (update, ""),
            (info, new + "data-version : def\n"),
            (listing, new),
            (info, new + "data-version : def\n"),
        ]
    )

    def run(cfg, tool, args):
        seen.append(cfg)
        expected, response = next(replies)
        assert tool == "rac" and args == expected
        assert cfg.timeout == (selection or {}).get("timeout", 60)
        return response

    monkeypatch.setattr(rac, "run", run)
    monkeypatch.setattr(
        clusters,
        "__salt__",
        {
            "onec_cluster.list": onec_cluster.list_,
            "onec_cluster.update": onec_cluster.update,
        },
    )
    monkeypatch.setitem(clusters.__opts__, "test", False)
    result = clusters.managed("label", settings={"name": "new"}, connection=selection)
    assert result["result"] is True and result["changes"] == {
        "name": {"old": "old", "new": "new"}
    }, result
    assert len(seen) == 4 and all(cfg is seen[0] for cfg in seen)
    assert choose.call_count == 1
    repeat = clusters.managed("label", settings={"name": "new"}, connection=selection)
    assert repeat["result"] is True and not repeat["changes"] and choose.call_count == 2
    assert len(seen) == 6 and seen[4] is seen[5] and seen[4] is not seen[0]


@pytest.mark.parametrize(
    "code,expected", [(866, "cp866"), (65001, "utf-8-sig"), (1251, "cp1251")]
)
def test_windows_encoding(code, expected):
    assert transport.windows_encoding(code) == expected


def test_unknown_windows_encoding():
    with pytest.raises(transport.SettingsError):
        transport.windows_encoding(437)


@pytest.mark.parametrize("selection", [None, {"ras": "secondary:2545"}])
def test_worker_chain(choose, selection, monkeypatch):
    seen = []

    def run(cfg, tool, args):
        seen.append(cfg)
        assert tool == "rac" and args[-1] == (selection or {}).get(
            "ras", "localhost:1545"
        )
        if args[:2] == ["cluster", "list"]:
            return f"cluster : {C}\nname : demo\n"
        assert "--cluster=" + C in args
        if args[:2] == ["server", "list"]:
            return f"server : {S}\nagent-host : single\nagent-port : 1540\n"
        assert args[:2] == ["server", "info"] and "--server=" + S in args
        return f"server : {S}\nagent-host : single\nagent-port : 1540\nconnections-limit : 12\ndata-version : abc\n"

    monkeypatch.setattr(rac, "run", run)
    monkeypatch.setattr(
        servers,
        "__salt__",
        {
            "onec_cluster.list": onec_cluster.list_,
            "onec_server.list": onec_server.list_,
            "onec_server.update": onec_server.update,
        },
    )
    ret = servers.managed(
        "single",
        settings={"connections_limit": 18},
        agent_port=1540,
        connection=selection,
    )
    assert ret["result"] is None and ret["changes"] == {
        "connections_limit": {"old": "12", "new": "18"}
    }, ret
    assert (
        len(seen) == 3
        and all(cfg is seen[0] for cfg in seen)
        and choose.call_count == 1
    )
    refused = servers.managed("single", settings={}, profile="prod", connection={})
    assert refused["result"] is False and "CONNECTION_CONFLICT" in refused["comment"]
    assert len(seen) == 3 and choose.call_count == 1


def test_local_tool_selection(choose, monkeypatch):
    from saltext.onec.modules import onec_ibcmd

    monkeypatch.setattr(onec, "_execute", lambda cfg, tool, args: BUILD)
    assert onec.version(tool="ras", connection={"platform_version": BUILD}) == BUILD
    choose.assert_called_once_with("ras", platform_version=BUILD, bin_dir=None)
    monkeypatch.setattr(onec_ibcmd._client, "config_info", lambda cfg, db: cfg.timeout)
    assert onec_ibcmd.config_info("db", connection={"timeout": 120}) == 120
    choose.assert_called_with("ibcmd", platform_version=None, bin_dir=None)


def test_uuid_not_reinterpreted_as_config(choose, monkeypatch):
    from saltext.onec.modules import onec_connection, onec_lock

    calls = []

    def run(cfg, tool, args):
        calls.append(args)
        assert args[-1] == "second:1545" and "--connection=" + S in args
        return ""

    monkeypatch.setattr(rac, "run", run)
    target = {"ras": "second:1545"}
    assert onec_lock.list_(cluster=C, connection=S, rac_connection=target) == []
    with pytest.raises(transport.SettingsError):
        onec_connection.info(C, S, rac_connection=target)
    assert len(calls) == 2


def test_unconfigured_and_broken_profiles_do_not_mix(choose, monkeypatch):
    for value in (None, {}, {"profiles": {}}, {"ras": "only:1545"}):
        monkeypatch.setattr(onec_cluster, "__opts__", {"onec": value})
        with pytest.raises(transport.SettingsError):
            onec_cluster.list_()
    choose.assert_not_called()


def test_nested_health(choose, monkeypatch):
    from saltext.onec.modules import onec_agent, onec_health

    calls = []

    def run(cfg, tool, args):
        calls.append(cfg)
        assert cfg.ras == "other:1555"
        if "--version" in args or "version" in args:
            return BUILD
        if args[:2] == ["cluster", "list"]:
            return f"cluster : {C}\nname : demo\n"
        assert args[:2] == ["server", "list"]
        return f"server : {S}\nusing : main\nenabled : yes\nstatus : active\n"

    monkeypatch.setattr(onec, "_execute", run)
    monkeypatch.setattr(rac, "run", run)
    monkeypatch.setattr(
        onec_health,
        "__salt__",
        {
            "onec.version": onec.version,
            "onec_cluster.list": onec_cluster.list_,
            "onec_server.list": onec_server.list_,
            "onec_agent.version": onec_agent.version,
        },
    )
    ret = onec_health.check(connection={"ras": "other:1555"})
    assert ret["healthy"], ret
    assert len(calls) == 4 and all(c is calls[0] for c in calls)
    choose.assert_called_once()
