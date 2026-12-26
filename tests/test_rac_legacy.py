"""Read compatibility with RAC 8.5.1; never relax versioned writes."""

import pytest

from saltext.onec.clients import admin, policies, rules, runtime, settings
from saltext.onec.modules import onec_cluster, onec_health, onec_infobase, onec_server
from saltext.onec.utils import transport

C = "11111111-1111-1111-1111-111111111111"
S = "22222222-2222-2222-2222-222222222222"
ERROR = "Ошибка разбора параметра: --get-data-version\r\n"


class Legacy:
    def __init__(self, output, error=ERROR):
        self.output, self.error = output, error
        self.calls = []

    def auth(self, *args):
        return []

    def run(self, args):
        self.calls.append(args)
        assert "list" in args or "info" in args
        if "--get-data-version" in args and self.error:
            raise transport._failure("rac", self.error)
        return self.output


@pytest.mark.parametrize(
    "api,key,target",
    [
        (onec_cluster, "cluster", C),
        (onec_server, "server", S),
        (onec_infobase, "infobase", S),
    ],
)
def test_plain_detail_after_exact_refusal(monkeypatch, api, key, target):
    client = Legacy(f"{key} : {target}\nname : Лаборатория\n")
    monkeypatch.setattr(api, "_client", lambda profile: client)
    row = api.info(C) if key == "cluster" else api.info(C, S)
    assert row[key] == target and row["data_version"] is None
    assert len(client.calls) == 2 and client.calls[0] == client.calls[1] + [
        "--get-data-version"
    ]


@pytest.mark.parametrize(
    "error",
    [
        None,
        "access denied",
        ERROR + "access denied",
        "unknown option: --name",
        "connection refused",
        "Ошибка разбора параметра: --get-data-version-x",
    ],
)
def test_malformed_or_other_errors_never_downgrade(monkeypatch, error):
    client = Legacy(f"cluster : {C}\nname : Lab\n", error)
    monkeypatch.setattr(onec_cluster, "_client", lambda profile: client)
    with pytest.raises((transport.SettingsError, transport.CommandError)):
        onec_cluster.info(C)
    assert len(client.calls) == 1


@pytest.mark.parametrize("kind", ["admin", "counter", "limit", "profile", "rule"])
def test_plain_inventory(kind):
    client = Legacy(
        "name : operator\nauth : pwd\npwd : must-not-return\n"
        if kind == "admin"
        else ""
    )
    if kind == "admin":
        assert admin.admins(client, C) == [{"name": "operator", "auth": "pwd"}]
    elif kind == "rule":
        assert rules.rules(client, C, S) == []
    else:
        assert policies.inventory(client, kind, C, None) == []
    assert len(client.calls) == 2
    assert client.calls[0] == client.calls[1] + ["--get-data-version"]


@pytest.mark.parametrize(
    "call",
    [
        lambda c: admin._admins(c, C, None),
        lambda c: policies._read(c, "limit", []),
        lambda c: rules._fetch_rules(c, []),
    ],
)
def test_internal_inventories_require_versions(call):
    client = Legacy("")
    with pytest.raises(transport.CommandError, match="RAC_VERSION_REQUIRED"):
        call(client)
    assert len(client.calls) == 1


def test_preview_has_real_diff_and_warning(monkeypatch):
    from saltext.onec.states import onec_cluster as state

    client = Legacy(f"cluster : {C}\nname : Lab\n")
    monkeypatch.setattr(onec_cluster, "_client", lambda profile: client)
    monkeypatch.setattr(state, "__opts__", {"test": True})
    monkeypatch.setattr(state, "__salt__", {"onec_cluster.update": onec_cluster.update})
    plan = state.managed("test", {"name": "Next"}, cluster=C)
    assert plan["result"] is None, plan
    assert plan["changes"] == {"name": {"old": "Lab", "new": "Next"}}
    assert "RAC_VERSION_REQUIRED" in plan["comment"]
    assert state.managed("test", {"name": "Lab"}, cluster=C)["changes"] == {}
    assert (
        state.managed("test", {"name": "Next"}, cluster=C, expected_data_version="aa")[
            "result"
        ]
        is False
    )


def test_server_preview_is_not_permission_to_write():
    client = Legacy(f"server : {S}\nconnections-limit : 12\n")
    args = (client, C, S, {"connections-limit": 3})
    assert settings.server_managed(*args, test=True)["plan_only"] is True
    with pytest.raises(transport.CommandError, match="RAC_VERSION_REQUIRED"):
        settings.server_managed(*args, test=False, write_policy="strict")
    assert len(client.calls) == 3


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "disabled",
        "partial",
        "pid",
        "wrong-port",
        "other-server",
        "stopped",
        "modern",
        "ambiguous",
    ],
)
def test_legacy_health_needs_positive_runtime_evidence(monkeypatch, bad):
    main = dict(server=S, using="main", agent_host="worker", cluster_port="1541")
    servers = [main]
    if bad == "disabled":
        main.update(status="active", enabled="no")
    if bad == "partial":
        main.update(status="active")
    if bad == "ambiguous":
        servers.append(dict(main, server=C))
    manager = dict(using="main", host="WORKER", port=1541, pid=10)
    worker = dict(host="worker", running=True, turned_on=True, pid=20)
    if bad == "pid":
        manager["pid"] = 0
    if bad == "wrong-port":
        manager["port"] = 1542
    if bad == "other-server":
        worker["server"] = C
    if bad == "stopped":
        worker["running"] = False

    def fn(value):
        return lambda **kw: value

    version = fn("8.5.1.1423")
    monkeypatch.setattr(onec_health, "__context__", {})
    monkeypatch.setattr(
        onec_health,
        "__salt__",
        {
            "onec.version": version,
            "onec_agent.version": version,
            "onec_cluster.list": fn([{"cluster": C}]),
            "onec_server.list": fn(servers),
            "onec_cluster.info": fn(
                {"cluster": C, "data_version": "aa" if bad == "modern" else None}
            ),
            "onec_manager.list": fn([manager]),
            "onec_process.list": fn([worker]),
        },
    )
    result = onec_health.check(cluster=C)
    if not bad:
        assert result["healthy"] and result["evidence"] == "manager_and_process"
        assert result["active_main"] == 1
    else:
        assert not result["healthy"]
        assert (
            "NO_ACTIVE_MAIN" if bad == "disabled" else "MAIN_STATUS_UNKNOWN"
        ) in result["error"]


@pytest.mark.parametrize(
    "identity", ["name : SessionService", "name : ", "name : mixed\ntype : bad", ""]
)
def test_legacy_service(identity):
    ctx = runtime.Runtime({}, {}, C, None, None)
    ctx.client = Legacy(f"manager : {S}\nmain-only : 1\n{identity}\n")
    if identity == "name : SessionService":
        assert ctx.inventory("service") == [
            {"name": "SessionService", "manager": S, "main_only": True}
        ]
    else:
        with pytest.raises(transport.SettingsError):
            ctx.inventory("service")


def test_legacy_service_settings_read_only():
    from saltext.onec.clients.service_settings import Settings

    ctx = Settings(Legacy(""), "cluster", C, None, None)
    assert ctx.snapshot() == {"settings": [], "data_version": None}
    with pytest.raises(transport.CommandError):
        ctx._read()


@pytest.mark.parametrize("rename", [False, True])
def test_8327_lifetime_refusal_never_sends_partial_rename(rename):
    # Sanitized 8.3.27.1559: the CLI can commit the name alone and exit zero.
    client = Legacy(
        f"cluster : {C}\nname : Локальный кластер\nlifetime-limit : 0\n",
        error=ERROR.rstrip() + "\n",
    )
    desired = {"lifetime-limit": 60}
    if rename:
        desired["name"] = "Проба"
    with pytest.raises(transport.SettingsError, match="LIFETIME_UNVERIFIED"):
        settings.cluster_managed(client, C, desired, test=True)
    with pytest.raises(transport.VersionFlagUnsupported, match="RAC_VERSION_REQUIRED"):
        settings.cluster_managed(client, C, desired, test=False, write_policy="strict")
    plain = ["cluster", "info", "--cluster=" + C]
    guarded = [*plain, "--get-data-version"]
    assert client.calls == [guarded, plain, guarded]
