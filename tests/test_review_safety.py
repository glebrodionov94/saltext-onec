"""Fail closed when RAC loses a creation identity or contradicts request scope."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import infobase, rules, session
from saltext.onec.utils.errors import PartialChangeError
from saltext.onec.utils.transport import CommandError, SettingsError, VersionConflict

CLUSTER = "abcdef01-1234-4321-8123-123456789abc"
SERVER = "abcdef02-1234-4321-8123-123456789abc"
UID = "abcdef03-1234-4321-8123-123456789abc"
EMPTY = "data-version : 01"
FIRST = (
    f"rule : {UID}\nrule-type : auto\nobject-variant : connection\n"
    "infobase-name : \napplication-ext : \npriority : 0\nactive : no\n\n"
    "data-version : 02"
)
AUTO = {"rule-type": "auto"}


def rac(*responses):
    client = Mock()
    client.auth.return_value = []
    client.run.side_effect = responses
    return client


def test_create_stderr_cannot_adopt_matching_replacement():
    registration = f"infobase : {UID}\nname : demo"
    info = (
        registration
        + "\ndbms : PostgreSQL\ndb-server : host\ndb-name : demo\ndata-version : 01"
    )
    client = rac("", CommandError("RAC_STDERR: private"), registration, info)
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED.*RAC_STDERR") as error:
        infobase.infobase_present(
            client, "demo", CLUSTER, "host", "demo", test=False, verify_delays=[]
        )
    assert "private" not in str(error.value)
    assert [call.args[0][1] for call in client.run.call_args_list] == [
        "summary",
        "create",
    ]


def test_insert_stderr_cannot_adopt_matching_replacement():
    client = rac(EMPTY, CommandError("RAC_STDERR: private"), FIRST)
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED.*RAC_STDERR") as error:
        rules.rules_managed(client, CLUSTER, SERVER, [AUTO], test=False)
    assert "private" not in str(error.value)
    assert [call.args[0][1] for call in client.run.call_args_list] == ["list", "insert"]


@pytest.mark.parametrize(
    "failure, code",
    [
        (SettingsError("RAC_ACCESS_DENIED: private"), "RAC_ACCESS_DENIED"),
        (SettingsError("private: details"), "RULE_UNCONFIRMED"),
        (VersionConflict("RAC_VERSION_CONFLICT: private"), "RAC_VERSION_CONFLICT"),
    ],
)
def test_rule_failure_after_verified_insert(failure, code):
    client = rac(EMPTY, f"rule : {UID}", FIRST, failure)
    with pytest.raises(
        PartialChangeError, match=code + ".*1 of 2 steps verified"
    ) as error:
        rules.rules_managed(
            client, CLUSTER, SERVER, [AUTO, {"rule-type": "never"}], test=False
        )
    assert "private" not in str(error.value)
    if not isinstance(failure, VersionConflict):
        assert "possible partial change" in str(error.value)
    assert client.run.call_count == 4


def test_readback_access_denied_after_verified_insert():
    client = rac(
        EMPTY, f"rule : {UID}", FIRST, "", SettingsError("RAC_ACCESS_DENIED: private")
    )
    with pytest.raises(
        CommandError, match="RAC_ACCESS_DENIED.*1 of 2 steps verified"
    ) as error:
        rules.rules_managed(
            client, CLUSTER, SERVER, [AUTO, {"rule-type": "never"}], test=False
        )
    assert "possible partial change" in str(error.value)
    assert "private" not in str(error.value)
    assert client.run.call_count == 5


@pytest.mark.parametrize("detail", [False, True])
def test_session_rejects_foreign_cluster_before_projection(detail):
    foreign = f"session : {UID}\ncluster : {SERVER}"
    if detail:
        client = rac(foreign)
    else:
        client = rac(f"session : {SERVER}\ncluster : {CLUSTER}\n\n" + foreign)
    with pytest.raises(SettingsError, match="SESSION_CONFLICT.*cluster"):
        if detail:
            session.session_info(client, CLUSTER, UID)
        else:
            session.sessions(client, CLUSTER)


@pytest.mark.parametrize("scope", ["", f"\ncluster : {CLUSTER.upper()}"])
def test_session_accepts_omitted_or_matching_cluster(scope):
    row = f"session : {UID}" + scope
    client = rac(row, row)
    assert session.sessions(client, CLUSTER) == [{"session": UID}]
    assert session.session_info(client, CLUSTER, UID) == {"session": UID}
