"""Release regressions: versioned RAC responses and one-shot writes only."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import admin, rules
from saltext.onec.utils.transport import CommandError, SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
BOSS = "name : boss\nauth : pwd\nread-only : no\n\n"
OTHER = "name : other\nauth : pwd\nread-only : no\n\n"
READER = "name : reader\nauth : pwd\nread-only : yes\n\n"
V1 = "data-version : 01"
V2 = "data-version : 02"


def rac(*responses):
    client = Mock()
    client.auth.return_value = []
    client.credentials.side_effect = lambda ref: (ref, "fixture")
    client.run.side_effect = responses
    return client


@pytest.mark.parametrize(
    "remaining", [READER, BOSS.replace(" : no", " : yes") + READER, BOSS]
)
def test_removal_requires_unchanged_survivors(remaining):
    client = rac(BOSS + READER + OTHER + V1, CommandError("lost"), remaining + V2)
    with pytest.raises(CommandError, match="Administrator removal not confirmed"):
        admin.admin_absent(client, "other", auth="boss", test=False)
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "remove",
        "list",
    ]


def test_registration_must_not_lose_existing_writer():
    client = rac(BOSS + V1, "", OTHER + V2)
    with pytest.raises(CommandError, match="Administrator not confirmed"):
        admin.admin_present(client, "other", "other", auth="boss", test=False)
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "register",
        "list",
    ]


@pytest.mark.parametrize("cluster", [None, C])
def test_lost_bootstrap_reply_does_not_use_new_identity(cluster):
    client = rac(V1, CommandError("lost"), CommandError("RAC_AUTH: denied"), BOSS + V2)

    def ensure():
        return admin.admin_present(
            client, "boss", "boss", cluster=cluster, bootstrap=True, test=False
        )

    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED"):
        ensure()
    assert [c.args[0][2] for c in client.run.call_args_list] == ["list", "register"]
    assert [c.args[0] for c in client.auth.call_args_list] == [None]

    # A separate invocation can verify the existing administrator without registering again.
    assert ensure() == {}
    assert [c.args[0] for c in client.auth.call_args_list] == [None, None, "boss"]
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "register",
        "list",
        "list",
    ]


def test_protected_then_empty_list_is_not_bootstrap_authority():
    client = rac(CommandError("RAC_AUTH_AGENT: denied"), V1, "", BOSS + V2)
    with pytest.raises(SettingsError, match="anonymous empty"):
        admin.admin_present(client, "boss", "boss", bootstrap=True, test=False)
    assert [c.args[0][2] for c in client.run.call_args_list] == ["list", "list"]


@pytest.mark.parametrize("test", [True, False])
def test_os_only_caller_cannot_prove_remaining_password_access(test):
    os_only = BOSS.replace("auth : pwd", "auth : os")
    client = rac(os_only + OTHER + V1, "", os_only + V2)
    with pytest.raises(SettingsError, match="last writable"):
        admin.admin_absent(client, "other", auth="boss", test=test)
    assert client.run.call_count == 1


AUTO = {"rule-type": "auto"}
NEVER = {"rule-type": "never"}
ALWAYS = {"rule-type": "always"}
X = "abcdef01-1234-4321-8123-123456789ab1"
Y = "abcdef01-1234-4321-8123-123456789ab2"


def rule(uid, kind):
    return (
        f"rule : {uid}\nobject-variant : connection\nservice : -1\n"
        f"infobase-name : \napplication-ext : \nrule-type : {kind}\npriority : 0\nactive : no\n\n"
    )


def test_verified_lost_rule_ack_is_reported_without_replay():
    first = rule(X, "auto")
    done = first + rule(Y, "never") + "data-version : 03"
    client = rac(V1, CommandError("lost"), first + V2, "", done, done)
    changes = rules.rules_managed(client, C, S, [AUTO, NEVER], test=False)
    assert changes["reconciled_after_error"] is True
    assert rules.rules_managed(client, C, S, [AUTO, NEVER], test=False) == {}
    calls = [c.args[0] for c in client.run.call_args_list]
    assert [args[1] for args in calls] == [
        "list",
        "insert",
        "list",
        "insert",
        "list",
        "list",
    ]
    assert "--data-version=02" in calls[3] and "--position=1" in calls[3]


@pytest.mark.parametrize("broken", [CommandError("private"), "not a rule list", V2])
def test_interrupted_series_reports_verified_prefix_then_replans(broken):
    first = rule(X, "auto")
    second = first + rule(Y, "never")
    client = rac(V1, "", first + V2, CommandError("lost"), broken)
    target = [AUTO, NEVER, ALWAYS]
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED.*1 of 3") as error:
        rules.rules_managed(client, C, S, target, test=False)
    assert "private" not in str(error.value)
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "insert",
        "list",
        "insert",
        "list",
    ]
    client.run.side_effect = [
        second + "data-version : 03",
        "",
        second + rule(C, "always") + "data-version : 04",
    ]
    result = rules.rules_managed(client, C, S, target, test=False)
    assert result["operations"] == [["insert", 2, None]]
    assert "--data-version=03" in client.run.call_args_list[-2].args[0]
    assert client.run.call_count == 8


@pytest.mark.parametrize(
    "reply", [f"rule : {Y}", "rule : broken", "unexpected private reply"]
)
def test_insert_cannot_adopt_unrelated_id_even_if_spec_matches(reply):
    first = rule(X, "auto")
    client = rac(
        V1, reply, first + V2, "", first + rule(Y, "never") + "data-version : 03"
    )
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED") as error:
        rules.rules_managed(client, C, S, [AUTO, NEVER], test=False)
    assert "private" not in str(error.value)
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "insert",
        "list",
    ]


def test_version_conflict_after_insert_preserves_verified_prefix():
    from saltext.onec.utils.errors import PartialChangeError, VersionConflict

    client = rac(
        V1, f"rule : {X}", rule(X, "auto") + V2, VersionConflict("RAC_VERSION_CONFLICT")
    )
    with pytest.raises(PartialChangeError, match="RAC_VERSION_CONFLICT.*1 of 3"):
        rules.rules_managed(client, C, S, [AUTO, NEVER, ALWAYS], test=False)
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "insert",
        "list",
        "insert",
    ]


@pytest.mark.parametrize("remove", [False, True])
@pytest.mark.parametrize("broken", [CommandError("private"), "name : boss"])
def test_unknown_admin_outcome_is_not_a_preflight_failure(remove, broken):
    before = BOSS + (OTHER if remove else "") + V1
    client = rac(before, CommandError("lost"), broken)
    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED") as error:
        if remove:
            admin.admin_absent(client, "other", auth="boss", test=False)
        else:
            admin.admin_present(client, "other", "other", auth="boss", test=False)
    assert "private" not in str(error.value)
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "remove" if remove else "register",
        "list",
    ]


@pytest.mark.parametrize(
    "before",
    [READER, BOSS.replace(" : no", " : yes"), BOSS.replace("auth : pwd", "auth : os")],
)
def test_registration_requires_an_existing_authenticated_writer(before):
    client = rac(before + V1, "", before + OTHER + V2)
    with pytest.raises(SettingsError, match="writable administrator"):
        admin.admin_present(client, "other", "other", auth="boss", test=False)
    assert client.run.call_count == 1
