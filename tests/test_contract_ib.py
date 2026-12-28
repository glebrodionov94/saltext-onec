"""Offline boundary tests for registration, storage and offline publication."""

from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_infobase as api
from saltext.onec.modules import onec_storage as storage
from saltext.onec.utils.errors import InvocationError, SettingsError

C = "11111111-1234-4321-8123-123456789abc"
IB = "22222222-1234-4321-8123-123456789abc"
UID = "33333333-1234-4321-8123-123456789abc"
REG = f"infobase : {IB}\nname : demo"


@pytest.fixture
def cli(monkeypatch, private_minion):
    obj = Mock()
    obj.auth.return_value = []
    monkeypatch.setattr(api, "_client", lambda *_: obj)
    monkeypatch.setattr(storage, "_Client", lambda *_: obj)
    return obj


@pytest.mark.parametrize("key", ["cluster", "infobase"])
def test_foreign_storage(cli, key):
    cli.run.return_value = f"storage : {UID}\n{key} : {UID}"
    with pytest.raises(SettingsError, match="IB_SCOPE"):
        storage.list_(C, IB)


def test_storage_scope_before_projection(cli):
    cli.run.return_value = (
        f"storage : {UID}\ncluster : {C.upper()}\ninfobase : {IB}\npath : SECRET"
    )
    assert storage.list_(C, IB) == [{"storage": UID}]


@pytest.mark.parametrize(
    "fun,args,options",
    [
        (storage.list_, (C, None), {}),
        (api.info, (C,), {}),
        (api.info, (C, IB, ""), {}),
        (api.info, (C, False), {}),
        (api.exists, ("", C), {}),
        (api.unregister, ("", C, IB), {}),
        (api.unregister, ("demo", C, ""), {}),
        (api.update, ("demo", C), {}),
        (api.update, ("demo", C), dict(descr="x", expected_data_version=False)),
        (api.update, ("demo", C), dict(descr="x", expected_data_version="f" * 257)),
        (api.update, ("demo", C), dict(descr="x", infobase="")),
        (api.ensure, ("demo", C, "host", "db"), dict(verify_delays=[False])),
        (api.ensure, ("demo", C, "host", "db"), dict(db_credential={})),
        (api.ensure, ("demo", C, "host", "db"), dict(descr=1)),
        (api.list_, (C,), dict(auth=False)),
        (storage.list_, (C, IB), dict(auth="!")),
    ],
)
def test_invalid_before_rac(cli, fun, args, options):
    cli.run.return_value = ""
    with pytest.raises(InvocationError):
        fun(*args, **options)
    assert cli.mock_calls == []


INFO = (
    REG
    + "\ndbms : PostgreSQL\ndb-server : host\ndb-name : db\ndb-user : owner\ndata-version : abc\ndescr : SECRET\nsessions-deny : off\nscheduled-jobs-deny : on\nlicense-distribution : deny"
)


def test_read_update_roundtrip(cli):
    cli.run.side_effect = [REG, INFO, REG, INFO, REG, INFO]
    row = api.info(C, name="demo")
    assert row["settings"] == dict(
        sessions_deny=False, scheduled_jobs_deny=True, license_distribution=False
    )
    assert all(type(v) is bool for v in row["settings"].values())
    assert row["sessions_deny"] == "off" and row["license_distribution"] == "deny"
    assert "SECRET" not in str(row) and "descr" not in row
    for test in (True, False):
        assert (
            api.update(
                "demo",
                C,
                infobase=row["infobase"],
                expected_data_version=row["data_version"],
                test=test,
                **row["settings"],
            )
            == {}
        )
    assert all("update" not in c.args[0] for c in cli.run.call_args_list)


def test_projection_does_not_invent_missing_or_unknown(cli):
    cli.run.return_value = (
        REG + "\ndata-version : ab\nsessions-deny : yes\nlicense-distribution : allow"
    )
    row = api.info(C, IB)
    assert row["settings"] == {"license_distribution": True}
    assert row["sessions_deny"] == "yes"


def test_plain_projection_excludes_unqualified_license(cli):
    from saltext.onec.utils.errors import VersionFlagUnsupported

    cli.run.side_effect = [
        VersionFlagUnsupported("no version"),
        INFO.replace("\ndata-version : abc", ""),
    ]
    row = api.info(C, IB)
    assert row["settings"] == dict(sessions_deny=False, scheduled_jobs_deny=True)
    assert row["license_distribution"] == "deny" and row["data_version"] is None


def test_never_overwrite_unknown_provider_enum(cli):
    cli.run.side_effect = [REG, INFO.replace("off", "SECRET")]
    with pytest.raises(SettingsError) as err:
        api.update("demo", C, sessions_deny=True)
    assert "SECRET" not in str(err.value)


TARGET = dict(cluster=C, infobase=IB, name="demo")


@pytest.mark.parametrize("operation", ["ensure", "update"])
def test_plan_names_resolved_target(cli, operation):
    cli.run.side_effect = [REG, INFO, REG, INFO, "", INFO.replace("off", "on")]
    args = ["host", "db"] if operation == "ensure" else []
    fun = getattr(api, operation)
    plan = fun("demo", C, *args, sessions_deny=True)
    assert plan["target"] == TARGET and cli.run.call_count == 2
    assert fun("demo", C, *args, sessions_deny=True, test=False) == plan


def test_creation_identifies_binding_and_no_unknown_uuid(cli):
    cli.run.return_value = ""
    plan = api.ensure(
        "demo", C, "host", "db", descr="SECRET", scheduled_jobs_deny=False
    )
    assert plan["target"] == dict(
        name="demo", cluster=C, dbms="PostgreSQL", db_server="host", db_name="db"
    )
    assert plan["settings"] == {"scheduled_jobs_deny": False} and "SECRET" not in str(
        plan
    )


def test_unregister_identity(cli):
    cli.run.side_effect = [REG, "", ""]
    assert api.unregister("demo", C, IB) == {"target": TARGET, "unregistered": IB}


@pytest.mark.parametrize("operation", ["ensure", "update"])
def test_partial_only_verified_properties(cli, operation):
    from saltext.onec.utils.errors import PartialChangeError

    after = (
        INFO.replace("off", "on")
        .replace("SECRET", "HIDDEN")
        .replace("abc\ndescr", "def\ndescr")
    )
    cli.run.side_effect = [REG, INFO, "", after]
    args = ["host", "db"] if operation == "ensure" else []
    with pytest.raises(PartialChangeError, match="RAC_UNCONFIRMED") as err:
        getattr(api, operation)(
            "demo",
            C,
            *args,
            sessions_deny=True,
            scheduled_jobs_deny=False,
            descr="HIDDEN",
            test=False,
        )
    assert err.value.changes == dict(
        target=TARGET,
        sessions_deny={"old": "off", "new": "on"},
        descr={"changed": True},
    )
    assert "HIDDEN" not in str(err.value) and "SECRET" not in str(err.value)
    assert cli.run.call_count == 4


@pytest.mark.parametrize(
    "reply,after",
    [
        ("", None),
        ("", INFO.replace("off", "on").replace("owner", "other")),
        ("", INFO.replace("off", "SECRET")),
        ("unknown", INFO.replace("off", "on")),
        (None, INFO.replace("off", "on")),
    ],
)
def test_unverified_update_no_partial(cli, reply, after):
    from saltext.onec.utils.errors import CommandError, PartialChangeError

    cli.run.side_effect = [
        REG,
        INFO,
        CommandError("RAC_TIMEOUT") if reply is None else reply,
        after or CommandError("RAC_IO"),
    ]
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED") as err:
        api.update("demo", C, sessions_deny=True, scheduled_jobs_deny=False, test=False)
    assert not isinstance(err.value, PartialChangeError)


def test_confirmed_registration_without_physical_db_claim(cli):
    from saltext.onec.utils.errors import PartialChangeError

    cli.run.side_effect = ["", "infobase : " + IB, REG, INFO]
    with pytest.raises(PartialChangeError, match="physical DB") as err:
        api.ensure(
            "demo",
            C,
            "host",
            "db",
            create_database=True,
            sessions_deny=True,
            test=False,
            verify_delays=[],
        )
    assert err.value.changes == dict(created="demo", infobase=IB, target=TARGET)
    assert cli.run.call_count == 4


@pytest.mark.parametrize(
    "ack,observed",
    [
        ("", INFO),
        ("infobase : " + IB, None),
        ("infobase : " + IB, INFO.replace("host", "other")),
    ],
)
def test_create_unknown_never_partial(cli, ack, observed):
    from saltext.onec.utils.errors import CommandError, PartialChangeError

    cli.run.side_effect = ["", ack, REG, observed or CommandError("RAC_IO")]
    with pytest.raises(CommandError) as err:
        api.ensure(
            "demo", C, "host", "db", sessions_deny=True, test=False, verify_delays=[]
        )
    assert not isinstance(err.value, PartialChangeError)


def test_partial_state_adapter(cli, monkeypatch):
    from saltext.onec.states import onec_infobase as state

    monkeypatch.setattr(state, "__salt__", {"onec_infobase.update": api.update})
    monkeypatch.setitem(state.__opts__, "test", False)
    cli.run.side_effect = [REG, INFO, "", INFO.replace("off", "on")]
    ret = state.managed("demo", cluster=C, sessions_deny=True, descr="HIDDEN")
    assert ret["result"] is False
    assert ret["changes"] == dict(
        target=TARGET, sessions_deny={"old": "off", "new": "on"}
    )
    assert "SECRET" not in str(ret) and "HIDDEN" not in str(ret)


@pytest.mark.parametrize("operation", ["info", "update"])
def test_unusable_version_is_provider_failure(cli, operation):
    detail = INFO.replace("data-version : abc", "data-version : " + "a" * 257)
    cli.run.side_effect = [REG, detail]
    with pytest.raises(SettingsError, match="VERSION_INVALID"):
        if operation == "info":
            api.info(C, name="demo")
        else:
            api.update("demo", C, sessions_deny=True)
    assert cli.run.call_count == 2
