"""Guard per-IB unregistration; do not treat all platform sessions as users."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import infobase
from saltext.onec.utils.transport import CommandError, SettingsError

C = "11111111-1234-4321-8123-123456789abc"
IB = "22222222-1234-4321-8123-123456789abc"
P = "33333333-1234-4321-8123-123456789abc"
CON = "44444444-1234-4321-8123-123456789abc"
S = "55555555-1234-4321-8123-123456789abc"
REG = f"infobase : {IB}\nname : demo"
SESSION = f"""session : {S}
session-id : 1
infobase : {IB}
process : {P}
connection : {CON}
user-name :
app-id : RAS
blocked-by-dbms : 0
blocked-by-ls : 0"""
RAS = f"""connection : {CON}
conn-id : 2
process : {P}
infobase : {IB}
application : RAS
session-number : 1
blocked-by-ls : 0"""
JOB = (
    RAS.replace(CON, S)
    .replace("RAS", "JobScheduler")
    .replace("number : 1", "number : 0")
    .replace("id : 2", "id : 0")
)


def client(*results):
    obj = Mock()
    obj.auth.return_value = ["--cluster-user=admin"]
    obj.run.side_effect = results
    return obj


@pytest.mark.parametrize(
    "sessions,connections",
    [
        (SESSION.replace("RAS", "1CV8C"), RAS),
        (SESSION, ""),
        ("", RAS),
        ("", JOB.replace("JobScheduler", "BackgroundJob")),
        ("", JOB.replace("number : 0", "number : 7")),
        ("", JOB.replace("id : 0", "id : 7")),
        ("", JOB.replace("ls : 0", "ls : 3")),
        (SESSION, RAS.replace(P, C)),
        (SESSION.replace("user-name :", "user-name : Bob"), RAS),
        (SESSION, RAS.replace("number : 1", "number : 2")),
        (SESSION, RAS.replace(IB, C)),
        (SESSION.replace("dbms : 0", "dbms : 7"), RAS),
        ("", JOB.replace("JobScheduler", "unknown")),
    ],
)
@pytest.mark.parametrize("dry", [True, False])
def test_busy_or_unverifiable(dry, sessions, connections):
    obj = client(REG, sessions, connections)
    with pytest.raises(SettingsError, match="IB_BUSY|IB_SCOPE"):
        infobase.infobase_absent(obj, "demo", C, IB, test=dry)
    assert all("list" in c.args[0] for c in obj.run.call_args_list)


@pytest.mark.parametrize(
    "sessions,connections",
    [("", ""), ("", JOB), (SESSION, RAS), (SESSION, RAS + "\n\n" + JOB)],
)
def test_internal_only(sessions, connections):
    obj = client(REG, sessions, connections, REG, "", "")
    assert infobase.infobase_absent(obj, "demo", C, IB, test=False) == {
        "unregistered": IB
    }
    commands = [c.args[0] for c in obj.run.call_args_list]
    for i, kind in enumerate(("session", "connection"), 1):
        assert commands[i] == [
            kind,
            "list",
            "--cluster=" + C,
            "--cluster-user=admin",
            "--infobase=" + IB,
        ]
    assert commands[4] == [
        "infobase",
        "drop",
        "--cluster=" + C,
        "--infobase=" + IB,
        "--cluster-user=admin",
    ]
    assert len(commands) == 6


def test_no_write_when_registration_changed():
    obj = client(REG, "", "", REG.replace(IB, C))
    with pytest.raises(SettingsError, match="IB_CHANGED"):
        infobase.infobase_absent(obj, "demo", C, IB, test=False)
    assert all("list" in c.args[0] for c in obj.run.call_args_list)


def test_failed_activity_query_never_triggers_drop():
    obj = client(REG, "", CommandError("connection list unavailable"))
    with pytest.raises(CommandError):
        infobase.infobase_absent(obj, "demo", C, IB, test=False)
    assert all("list" in c.args[0] for c in obj.run.call_args_list)


@pytest.mark.parametrize(
    "sessions,connection,extra",
    [
        (SESSION, RAS, f"session : {C}"),
        (SESSION, RAS, "session-id : 2"),
        (SESSION, RAS, "session : "),
        ("", JOB, f"session : {S}"),
        ("", JOB, "session-id : 7"),
        ("", JOB, "session-id : 0"),
    ],
)
def test_contradictory_session_never_drops(sessions, connection, extra):
    obj = client(REG, sessions, connection + "\n" + extra, REG, "", "")
    with pytest.raises(SettingsError, match="IB_BUSY"):
        infobase.infobase_absent(obj, "demo", C, IB, test=False)
    assert all("drop" not in call.args[0] for call in obj.run.call_args_list)


def test_consistent_explicit_ras_session():
    obj = client(REG, SESSION, RAS + f"\nsession : {S.upper()}\nsession-id : 1")
    assert infobase.infobase_absent(obj, "demo", C, IB)["unregistered"] == IB


@pytest.mark.parametrize("extra", ["session-number : 2", "conn-id : 9"])
def test_reverse_conflict(extra):
    obj = client(REG, SESSION + "\n" + extra, RAS)
    with pytest.raises(SettingsError, match="IB_BUSY"):
        infobase.infobase_absent(obj, "demo", C, IB)


@pytest.mark.parametrize(
    "sessions,connection",
    [
        (SESSION + "\napplication : Other", RAS),
        (SESSION, RAS + "\napp-id : Other"),
        ("", JOB + "\napp-id : Other"),
    ],
)
def test_contradictory_application_blocks(sessions, connection):
    obj = client(REG, sessions, connection)
    with pytest.raises(SettingsError, match="IB_BUSY"):
        infobase.infobase_absent(obj, "demo", C, IB)
