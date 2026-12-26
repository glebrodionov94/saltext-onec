"""Experimental Windows updates: use native command shapes, not a live RAC."""

from types import SimpleNamespace

import pytest
from test_write_policy import C, Lab, S

from saltext.onec.clients import infobase, plain_build, settings, updates
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

WIN = "8.5.1.1423"


@pytest.fixture(autouse=True)
def windows(monkeypatch):
    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32"))


def lab(mode):
    client = Lab(mode)
    client.build = [WIN, WIN]
    return client


def manage(client, desired, **kwargs):
    if client.mode == "cluster":
        return settings.cluster_managed(client, C, desired, **kwargs)
    return settings.server_managed(client, C, S, desired, **kwargs)


@pytest.mark.parametrize(
    "mode,desired",
    [
        ("cluster", {"name": "Next", "expiration-timeout": 120}),
        ("server", {"connections-limit": 200, "infobases-limit": 10}),
    ],
)
def test_settings_plan_write_repeat(mode, desired):
    client = lab(mode)
    plan = manage(client, desired, test=True)
    assert plan.get("unversioned") is True and not client.writes
    flags = ["--cluster=" + C]
    if mode == "server":
        flags.append("--server=" + S)
    info = [mode, "info", *flags]
    assert client.calls == [
        [*info, "--get-data-version"],
        info,
        ["--version"],
        ["agent", "version"],
    ]
    assert manage(client, desired, test=False) == plan
    assert manage(client, desired, test=False) == {}
    assert client.writes == [
        [mode, "update", *flags, *(f"--{k}={v}" for k, v in desired.items())]
    ]


@pytest.mark.parametrize(
    "mode,key,old,new",
    [
        ("cluster", "load-balancing-mode", "performance", "memory"),
        ("server", "safe-call-memory-limit", "0", 1),
        ("server", "temporary-allowed-total-memory-time-limit", "0", 1),
    ],
)
def test_reject_mixed_linux_only_changes_before_build(mode, key, old, new):
    client = lab(mode)
    client.row[key] = old
    desired = {"name": "Next"} if mode == "cluster" else {"connections-limit": 200}
    desired[key] = new
    assert manage(client, desired, test=True)["plan_only"]
    with pytest.raises(SettingsError, match="RAC_UNSUPPORTED"):
        manage(client, desired, test=False)
    assert all(call[:2] == [mode, "info"] for call in client.calls)


def database():
    client = lab("infobase")
    client.row["dbms"] = "MSSQLServer"
    return client


def update(client, **kwargs):
    return infobase.update(client, "ERP", C, infobase=S, descr="New", **kwargs)


@pytest.mark.parametrize("name", ["A", "Sales_01-Test", "Z" * 128])
def test_bound_infobase_update(name):
    client = database()
    client.row["db-name"] = name
    desired = dict(sessions_deny=True, scheduled_jobs_deny=True)
    plan = update(client, test=True, **desired)
    assert plan == {
        "descr": {"old": "Old", "new": "New"},
        "scheduled-jobs-deny": {"old": "off", "new": "on"},
        "sessions-deny": {"old": "off", "new": "on"},
        "unversioned": True,
    }
    assert not client.writes
    assert update(client, test=False, **desired) == plan
    assert update(client, test=False, **desired) == {}
    assert len(client.writes) == 1
    assert client.writes[0][:4] == [
        "infobase",
        "update",
        "--cluster=" + C,
        "--infobase=" + S,
    ]
    assert sorted(client.writes[0][4:]) == [
        "--descr=New",
        "--scheduled-jobs-deny=on",
        "--sessions-deny=on",
    ]


@pytest.mark.parametrize(
    "key,value",
    [
        ("dbms", "PostgreSQL"),
        ("dbms", "MSSQL"),
        ("dbms", "mssqlserver"),
        ("dbms", None),
        ("db-user", None),
        ("db-user", ""),
        ("db-server", None),
        ("db-server", "db;other"),
        ("db-name", None),
        *(
            ("db-name", db)
            for db in (
                "",
                "Master",
                "Model",
                "MSDB",
                "tempdb",
                "ｍaster",
                "a;b",
                "A" * 129,
            )
        ),
    ],
)
def test_unsafe_binding_before_version_probe(key, value):
    client = database()
    if value is None:
        del client.row[key]
    else:
        client.row[key] = value
    assert update(client, test=True)["plan_only"]
    with pytest.raises(SettingsError, match="IB_SCOPE"):
        update(client, test=False)
    assert not client.writes and all(call[0] == "infobase" for call in client.calls)


def test_license_change_blocks_whole_infobase_update():
    client = database()
    client.row["license-distribution"] = "deny"
    with pytest.raises(SettingsError, match="RAC_UNSUPPORTED"):
        update(client, test=False, license_distribution=True)
    assert not client.writes and all(call[0] == "infobase" for call in client.calls)


@pytest.mark.parametrize("mode,key", [("cluster", "host"), ("server", "agent-host")])
def test_blank_endpoint_before_build(mode, key):
    client = lab(mode)
    client.row[key] = '"   "'
    desired = {"name": "Next"} if mode == "cluster" else {"connections-limit": 200}
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        manage(client, desired, test=False)
    assert all(call[:2] == [mode, "info"] for call in client.calls)


@pytest.mark.parametrize("side", [0, 1])
def test_unmatched_windows_build(side):
    client = database()
    client.build[side] = "8.5.1.1424"
    assert update(client, test=True)["plan_only"]
    with pytest.raises(SettingsError, match="RAC_BUILD"):
        update(client, test=False)
    assert not client.writes


@pytest.mark.parametrize(
    "field", ["dbms", "db-name", "db-user", "db-server", "permission-code"]
)
@pytest.mark.parametrize("when", [2, 3])
def test_full_snapshot_required(field, when):
    client = database()
    client.mutate = lambda: (
        client.row.update({field: "other"}) if client.reads == when else None
    )
    error = "RAC_VERSION_CONFLICT" if when == 2 else "RAC_UNCONFIRMED"
    with pytest.raises((CommandError, SettingsError), match=error):
        update(client, test=False)
    assert len(client.writes) == int(when == 3)


def test_matching_readback_cannot_rescue_lost_ack():
    client = database()
    client.ack = CommandError("RAC_TIMEOUT")
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED"):
        update(client, test=False)
    assert len(client.writes) == 1 and client.reads == 3


def test_versioned_mssql_uses_token_without_build_probe():
    client = database()
    client.error = None
    client.version = "ab"
    assert update(client, test=False) == {"descr": {"old": "Old", "new": "New"}}
    assert len(client.writes) == 1 and "--data-version=ab" in client.writes[0]
    assert all(call[0] == "infobase" for call in client.calls)


@pytest.mark.parametrize(
    "kwargs", [{"write_policy": "strict"}, {"expected_data_version": "ab"}]
)
def test_no_build_probe_on_guarded_request(kwargs):
    client = database()
    error = (
        VersionFlagUnsupported if "expected_data_version" in kwargs else SettingsError
    )
    with pytest.raises(error, match="RAC_VERSION_REQUIRED"):
        update(client, test=False, **kwargs)
    assert not client.writes and all(call[0] == "infobase" for call in client.calls)
