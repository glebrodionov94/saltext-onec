"""Registration writes must preserve the identity and scope observed before writing."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import infobase as ib
from saltext.onec.utils.transport import CommandError, SettingsError, VersionConflict

C = "11111111-1234-4321-8123-123456789abc"
UID = "22222222-1234-4321-8123-123456789abc"
OTHER = "33333333-1234-4321-8123-123456789abc"
REG = f"infobase : {UID}\nname : demo"
PEER = f"infobase : {OTHER}\nname : other"
INFO = (
    REG
    + "\ndbms : PostgreSQL\ndb-server : host\ndb-name : pgdemo\ndb-user : owner\ndb-schema : public\nsessions-deny : off\ndescr : old\ndata-version : abc"
)
AFTER = INFO.replace("descr : old", "descr : new").replace(
    "version : abc", "version : def"
)


def client(*results):
    obj = Mock()
    obj.auth.return_value = []
    obj.run.side_effect = results
    return obj


def writes(obj):
    return [
        call.args[0][1]
        for call in obj.run.call_args_list
        if call.args[0][1] in ("create", "update", "drop")
    ]


def ensure(obj, **kwargs):
    return ib.infobase_present(
        obj, "demo", C, "host", "pgdemo", test=False, verify_delays=[], **kwargs
    )


@pytest.mark.parametrize(
    "ack", ["", CommandError("RAC_TIMEOUT: hidden"), "infobase : " + UID]
)
def test_create_cannot_adopt_renamed_registration(ack):
    obj = client(REG.replace("demo", "other"), ack, REG, INFO)
    with pytest.raises(CommandError, match="RAC_IDENTITY_CONFLICT"):
        ensure(obj)
    assert writes(obj) == ["create"]


def test_drop_must_not_accept_truncated_readback_after_lost_reply():
    both = REG + "\n\n" + PEER
    obj = client(both, "", "", both, CommandError("RAC_TIMEOUT: hidden"), "")
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED"):
        ib.infobase_absent(obj, "demo", C, UID, test=False)
    assert writes(obj) == ["drop"]


def test_drop_rechecks_peers_before_writing():
    obj = client(REG + "\n\n" + PEER, "", "", REG, "", "")
    with pytest.raises(SettingsError, match="IB_CHANGED"):
        ib.infobase_absent(obj, "demo", C, UID, test=False)
    assert not writes(obj)


def managed(obj, **kwargs):
    return ib.update(obj, "demo", C, infobase=UID, test=False, **kwargs)


@pytest.mark.parametrize("apply", [ensure, managed])
@pytest.mark.parametrize(
    "result",
    [
        AFTER.replace("owner", "other"),
        AFTER.replace("public", "private"),
        AFTER.replace("deny : off", "deny : on"),
        AFTER.replace("pgdemo", "different"),
        AFTER.replace("db-user : owner\n", ""),
        CommandError("RAC_IO: hidden"),
    ],
)
def test_update_rejects_partial_or_unverifiable_result(apply, result):
    obj = client(REG, INFO, CommandError("RAC_TIMEOUT: hidden"), result)
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED") as err:
        apply(obj, descr="new")
    assert "hidden" not in str(err.value)
    assert writes(obj) == ["update"]


@pytest.mark.parametrize("apply", [ensure, managed])
def test_update_marks_lost_reply_and_checks_unmanaged_fields(apply):
    obj = client(REG, INFO, CommandError("RAC_TIMEOUT: hidden"), AFTER)
    assert apply(obj, descr="new") == {
        "descr": {"old": "old", "new": "new"},
        "reconciled_after_error": True,
        "write_error": "RAC_TIMEOUT",
    }
    assert writes(obj) == ["update"]


@pytest.mark.parametrize("operation", ["create", "drop", "update"])
def test_explicit_rejection_is_not_a_lost_ack(operation):
    error = CommandError("RAC_CONFLICT: hidden")
    with pytest.raises(CommandError, match="RAC_CONFLICT") as err:
        if operation == "create":
            obj = client("", error, REG, INFO)
            ensure(obj)
        elif operation == "drop":
            obj = client(REG, "", "", REG, error, "")
            ib.infobase_absent(obj, "demo", C, UID, test=False)
        else:
            obj = client(REG, INFO, error, AFTER)
            managed(obj, descr="new")
    assert "hidden" not in str(err.value)
    assert writes(obj) == [operation]


@pytest.mark.parametrize("result", [CommandError("RAC_AUTH: hidden"), "not a listing"])
def test_drop_read_failure_reports_uncertain_write(result):
    obj = client(REG, "", "", REG, CommandError("RAC_TIMEOUT: hidden"), result)
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED") as err:
        ib.infobase_absent(obj, "demo", C, UID, test=False)
    assert "hidden" not in str(err.value)
    assert writes(obj) == ["drop"]


@pytest.mark.parametrize(
    "readback",
    [
        ["not a listing"],
        [REG, INFO.replace("db-name : pgdemo\n", "")],
        [REG, INFO.replace("descr : old\n", "")],
        [REG, INFO.replace("pgdemo", "different")],
    ],
)
def test_create_bad_readback_reports_possible_partial_write(readback):
    obj = client("", CommandError("RAC_TIMEOUT: hidden"), *readback)
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED.*physical DB") as err:
        ensure(obj, descr="old", create_database=True)
    assert "hidden" not in str(err.value)
    assert writes(obj) == ["create"]


def test_create_cannot_ignore_wrong_name_for_returned_uuid(monkeypatch):
    monkeypatch.setattr(ib.time, "sleep", lambda _: None)
    obj = client("", "infobase : " + UID, REG.replace("demo", "other"), REG, INFO)
    with pytest.raises(CommandError, match="RAC_IDENTITY_CONFLICT"):
        ib.infobase_present(
            obj, "demo", C, "host", "pgdemo", test=False, verify_delays=[1]
        )
    assert writes(obj) == ["create"]


@pytest.mark.parametrize("extra", ["user-name : user", "blocked-by-dbms : 7"])
@pytest.mark.parametrize("test", [True, False])
def test_idle_scheduler_cannot_override_user_or_blocking_evidence(extra, test):
    scheduler = f"""connection : {OTHER}
process : {C}
infobase : {UID}
application : JobScheduler
conn-id : 0
session-number : 0
blocked-by-ls : 0
{extra}"""
    obj = client(REG, "", scheduler, REG, "", "")
    with pytest.raises(SettingsError, match="IB_BUSY"):
        ib.infobase_absent(obj, "demo", C, UID, test=test)
    assert not writes(obj)


def test_changed_credential_cannot_pair_new_password_with_old_user():
    obj = client("", "", REG, INFO)
    obj.entry.return_value = ("owner", {})
    obj.credentials.return_value = ("different", "secret")
    with pytest.raises(SettingsError, match="RAC_IDENTITY_CONFLICT"):
        ensure(obj, db_credential="ref")
    assert not writes(obj)


@pytest.mark.parametrize("where", ["summary", "detail", "connection"])
def test_explicit_foreign_cluster_never_authorizes_a_write(where):
    foreign = "\ncluster : " + OTHER
    if where == "connection":
        activity = f"""connection : {OTHER}
process : {C}
infobase : {UID}
application : JobScheduler
conn-id : 0
session-number : 0
blocked-by-ls : 0{foreign}"""
        obj = client(REG, "", activity, REG, "", "")
        with pytest.raises(SettingsError, match="IB_SCOPE"):
            ib.infobase_absent(obj, "demo", C, UID, test=False)
    else:
        obj = client(
            REG + (foreign if where == "summary" else ""),
            INFO + (foreign if where == "detail" else ""),
            "",
            AFTER,
        )
        with pytest.raises(SettingsError, match="IB_SCOPE"):
            ensure(obj, descr="new")
    assert not writes(obj)


@pytest.mark.parametrize("operation", ["update", "drop"])
def test_uncertain_write_retains_only_safe_error_code(operation):
    lost = CommandError("RAC_TIMEOUT: hidden")
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED.*RAC_TIMEOUT") as err:
        if operation == "drop":
            obj = client(REG, "", "", REG, lost, REG)
            ib.infobase_absent(obj, "demo", C, UID, test=False)
        else:
            obj = client(REG, INFO, lost, INFO)
            managed(obj, descr="new")
    assert "hidden" not in str(err.value)
    assert writes(obj) == [operation]


def test_lost_drop_reply_verified_against_remaining_peer_without_replay():
    obj = client(
        REG + "\n\n" + PEER,
        "",
        "",
        PEER + "\n\n" + REG,
        CommandError("RAC_TIMEOUT: hidden"),
        PEER,
    )
    assert ib.infobase_absent(obj, "demo", C, UID, test=False) == {
        "unregistered": UID,
        "reconciled_after_error": True,
        "write_error": "RAC_TIMEOUT",
    }
    assert writes(obj) == ["drop"]
    assert obj.run.call_args_list[4].args[0] == [
        "infobase",
        "drop",
        "--cluster=" + C,
        "--infobase=" + UID,
    ]


def test_lost_create_reply_allows_verified_addition_beside_existing_peer():
    obj = client(
        PEER,
        CommandError("RAC_TIMEOUT: hidden"),
        REG + "\n\n" + PEER,
        INFO.replace("host", "HOST"),
    )
    result = ensure(obj, descr="old")
    assert result["infobase"] == UID
    assert result["reconciled_after_error"] and result["write_error"] == "RAC_TIMEOUT"
    assert writes(obj) == ["create"]


def test_version_conflict_even_if_another_writer_converged():
    obj = client(REG, INFO, VersionConflict("RAC_VERSION_CONFLICT"), AFTER)
    with pytest.raises(VersionConflict):
        managed(obj, descr="new")
    assert writes(obj) == ["update"]
    assert obj.run.call_args_list[-1].args[0][:2] == ["infobase", "info"]


def test_access_denied_not_a_timeout():
    obj = client("", CommandError("RAC_ACCESS_DENIED: hidden"), REG, INFO)
    with pytest.raises(CommandError, match="RAC_ACCESS_DENIED") as err:
        ensure(obj)
    assert "hidden" not in str(err.value)
    assert writes(obj) == ["create"]
