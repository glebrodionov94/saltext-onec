"""MSSQLServer uses the existing public Salt contract; SQL stays outside the module."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.onec.clients import plain_build, updates
from saltext.onec.modules import onec_infobase as api
from saltext.onec.states import onec_infobase as state
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError, _failure

C = "11111111-1234-4321-8123-123456789abc"
UID = "22222222-1234-4321-8123-123456789abc"
REG = f"infobase : {UID}\nname : demo"
INFO = (
    REG
    + "\ndbms : MSSQLServer\ndb-server : HOST\ndb-name : demo1\ndb-user : owner\nscheduled-jobs-deny : on"
)
ARGS = dict(
    name="demo",
    cluster=C,
    db_server="host",
    db_name="demo1",
    dbms="MSSQLServer",
    db_credential="sql",
    scheduled_jobs_deny=True,
    verify_delays=[],
)


@pytest.fixture
def cli(private_minion, monkeypatch):
    obj = Mock()
    obj.auth.return_value = []
    obj.entry.return_value = ("owner", {})
    obj.credentials.return_value = ("owner", "fixture-only")
    monkeypatch.setattr(api, "_client", lambda profile: obj)
    monkeypatch.setattr(state, "__salt__", {"onec_infobase.ensure": api.ensure})
    return obj


@pytest.mark.parametrize("create", [False, True])
def test_state_create_and_register(cli, create):
    cli.run.side_effect = [
        "",
        "",
        "infobase : " + UID,
        REG,
        INFO + "\ndata-version : 01",
        REG,
        INFO + "\ndata-version : 01",
    ]
    state.__opts__["test"] = True
    plan = state.present(**ARGS, create_database=create)
    assert plan["result"] is None, plan
    assert cli.run.call_count == 1 and cli.run.call_args.args[0][:3] == [
        "infobase",
        "summary",
        "list",
    ]
    state.__opts__["test"] = False
    first = state.present(**ARGS, create_database=create)
    assert first["result"] and first["changes"]["infobase"] == UID, first
    repeat = state.present(**ARGS, create_database=create)
    assert repeat["result"] and not repeat["changes"], repeat
    writes = [
        c.args[0]
        for c in cli.run.call_args_list
        if c.args[0][1] in ("create", "update", "drop")
    ]
    assert len(writes) == 1 and writes[0][1] == "create"
    assert ("--create-database" in writes[0]) is create
    assert {
        "--dbms=MSSQLServer",
        "--db-name=demo1",
        "--db-user=owner",
        "--db-pwd=fixture-only",
    } <= set(writes[0])
    assert "fixture-only" not in str([plan, first, repeat])


@pytest.mark.parametrize(
    "overrides",
    [
        {"dbms": "MSSQL"},
        {"dbms": "OracleDatabase"},
        {"dbms": None},
        {"db_credential": None},
        {"db_name": "master"},
        {"db_name": "MsDb"},
        {"db_name": "tempdb"},
        {"db_name": "model"},
        {"db_name": "ｍaster"},
        {"db_name": "mástér"},
        {"db_name": "База1"},
        {"db_name": "demo１"},
        {"db_name": "a" * 129},
        {"db_name": "sales;foo"},
        {"db_server": "host;trusted_connection=yes"},
    ],
)
def test_validate_before_network(cli, overrides):
    cli.run.side_effect = AssertionError("Unexpected RAC call")
    with pytest.raises(InvocationError, match="IB_DBMS|MSSQL_"):
        api.ensure(**{**ARGS, **overrides}, test=False)
    assert not cli.mock_calls


@pytest.mark.parametrize("db_name", ["a", "Sales_01-Test", "Z" * 128])
def test_ascii_database_names(cli, db_name):
    cli.run.return_value = ""
    plan = api.ensure(**{**ARGS, "db_name": db_name}, test=True)
    assert plan["created"] == ARGS["name"]


def refused():
    return _failure("rac", "Ошибка разбора параметра: --get-data-version")


@pytest.mark.parametrize(
    "reply", ["infobase : " + UID, CommandError("RAC_TIMEOUT: incomplete")]
)
def test_legacy_readback_only_after_single_create(cli, reply):
    cli.run.side_effect = ["", reply, REG, refused(), INFO, REG, refused(), INFO]
    result = api.ensure(**ARGS, test=False)
    assert result["infobase"] == UID
    assert bool(result.get("reconciled_after_error")) == isinstance(reply, CommandError)
    assert api.ensure(**ARGS, test=False) == {}
    assert sum(c.args[0][1] == "create" for c in cli.run.call_args_list) == 1


@pytest.mark.parametrize(
    "bad",
    [
        INFO.replace("MSSQLServer", "PostgreSQL"),
        INFO.replace("HOST", "other"),
        INFO.replace("owner", "other"),
        INFO.replace("demo1", "other"),
        INFO.replace(UID, C),
    ],
)
def test_legacy_registration_must_match(cli, bad):
    cli.run.side_effect = [REG, refused(), bad]
    with pytest.raises(SettingsError, match="repoint|identity"):
        api.ensure(**ARGS, test=False)
    assert all(c.args[0][1] in ("summary", "info") for c in cli.run.call_args_list)


@pytest.mark.parametrize("managed", [False, True])
def test_no_unversioned_mssql_update_on_linux(cli, monkeypatch, managed):
    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="linux"))
    cli.run.side_effect = [REG, refused(), INFO] * 3
    fn = api.update if managed else api.ensure
    args = dict(name="demo", cluster=C) if managed else ARGS
    args = {**args, "scheduled_jobs_deny": False}
    assert fn(**args, test=True)["plan_only"] is True
    with pytest.raises(SettingsError, match="RAC_VERSION_REQUIRED"):
        fn(**args, test=False, write_policy="strict")
    with pytest.raises(SettingsError, match="IB_SCOPE"):
        fn(**args, test=False)
    assert all(c.args[0][1] in ("summary", "info") for c in cli.run.call_args_list)


@pytest.mark.parametrize("managed", [False, True])
def test_qualified_windows_existing_ib(cli, monkeypatch, managed):
    for module in (updates, plain_build):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32"))
    after = INFO.replace("deny : on", "deny : off")
    cli.run.side_effect = [
        REG,
        refused(),
        INFO,
        "8.5.1.1423",
        "8.5.1.1423",
        INFO,
        "",
        after,
        REG,
        refused(),
        after,
    ]
    fn = api.update if managed else api.ensure
    args = dict(name="demo", cluster=C) if managed else ARGS
    args = {**args, "scheduled_jobs_deny": False}
    assert fn(**args, test=False) == {
        "target": {"cluster": C, "name": ARGS["name"], "infobase": UID},
        "scheduled_jobs_deny": {"old": "on", "new": "off"},
        "unversioned": True,
    }
    assert fn(**args, test=False) == {}
    assert [c.args[0] for c in cli.run.call_args_list if "update" in c.args[0]] == [
        [
            "infobase",
            "update",
            "--cluster=" + C,
            "--infobase=" + UID,
            "--scheduled-jobs-deny=off",
        ]
    ]


def test_no_unknown_create_switch(cli):
    cli.run.side_effect = [""]
    with pytest.raises(SettingsError, match="IB_SESSIONS"):
        api.ensure(**ARGS, sessions_deny=True, test=False)
    assert cli.run.call_count <= 1


PROC = "33333333-1234-4321-8123-123456789abc"
CONN = "44444444-1234-4321-8123-123456789abc"
IDLE = f"""connection : {CONN}
process : {PROC}
infobase : {UID}
application : RAS
conn-id : 2
session-number : 0
host : node
connected-at : 2026-01-01T10:01:02
blocked-by-ls : 0"""
PROCESS = f"process : {PROC}\nrunning : yes\nturned-on : yes\nhost : node"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "version",
        "inactive",
        "foreign",
        "detail",
        "new-session",
        "new-connection",
        "blocked",
        "session-ref",
        "other-app",
        "missing-host",
        "duplicate",
        "other-host",
        "bad-id",
    ],
)
def test_exact_legacy_ras_guard(cli, bad):
    row = {
        "blocked": IDLE + "\nblocked-by-dbms : 1",
        "session-ref": IDLE + "\nsession : " + UID,
        "other-app": IDLE.replace("RAS", "1CV8C"),
        "missing-host": IDLE.replace("host : node", "host : "),
        "duplicate": IDLE + "\n\n" + IDLE.replace(CONN, C),
        "bad-id": IDLE.replace("conn-id : 2", "conn-id : 0"),
    }.get(bad, IDLE)
    process = {
        "inactive": PROCESS.replace("yes", "no"),
        "foreign": PROCESS + "\ncluster : " + UID,
        "other-host": PROCESS.replace("node", "other"),
    }.get(bad, PROCESS)
    detail = IDLE.replace("id : 2", "id : 3") if bad == "detail" else row
    version = "8.5.4.2072" if bad == "version" else "8.5.1.1423"
    session = f"session : {C}\ninfobase : {UID}" if bad == "new-session" else ""
    after = "" if bad == "new-connection" else row
    cli.run.side_effect = [
        REG,
        "",
        row,
        version,
        process,
        detail,
        session,
        after,
        REG,
        "",
        "",
    ]
    if bad:
        with pytest.raises(SettingsError, match="IB_BUSY|IB_SCOPE"):
            api.unregister("demo", C, UID, test=False)
        assert all("drop" not in c.args[0] for c in cli.run.call_args_list)
    else:
        assert api.unregister("demo", C, UID, test=False) == {
            "unregistered": UID,
            "target": {"cluster": C, "name": "demo", "infobase": UID},
        }
        calls = [c.args[0] for c in cli.run.call_args_list]
        assert calls[3] == ["agent", "version"]
        assert calls[4] == ["process", "info", "--cluster=" + C, "--process=" + PROC]
        assert calls[5] == [
            "connection",
            "info",
            "--cluster=" + C,
            "--connection=" + CONN,
        ]
        assert calls[1:3] == calls[6:8]
        assert calls[9] == ["infobase", "drop", "--cluster=" + C, "--infobase=" + UID]
