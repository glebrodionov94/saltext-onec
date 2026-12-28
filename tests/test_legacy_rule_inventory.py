"""Legacy TNF inventory, including sanitized Windows 8.5.1.1423 examples."""

from unittest.mock import Mock, call

import pytest

from saltext.onec.clients import rules
from saltext.onec.modules import onec_rule
from saltext.onec.utils import transport

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
X = "abcdef01-1234-4321-8123-123456789ab1"
Y = "abcdef01-1234-4321-8123-123456789ab2"
LIST = ["rule", "list", "--cluster=" + C, "--server=" + S, "--cluster-user=reader"]
VERSIONED = [*LIST, "--get-data-version"]


def client_for(*responses):
    client = Mock()
    client.auth.return_value = ["--cluster-user=reader"]
    client.run.side_effect = responses
    return client


def unsupported():
    return transport._failure("rac", "Ошибка разбора параметра: --get-data-version\r\n")


def legacy(uid=X, object_type="", extra=""):
    return (
        f"rule : {uid}\nobject-type : {object_type}\ninfobase-name : База\n"
        f"rule-type : always\napplication-ext : \npriority : 7\n{extra}\n"
    )


@pytest.mark.parametrize("normalized", [True, False])
def test_plain_rule_inventory_is_ordered_opaque_and_projected(monkeypatch, normalized):
    data = (
        legacy(
            Y.upper(), "001", f"server : {S.upper()}\ncluster : {C}\npwd : private\n"
        )
        + legacy()
        + legacy(C, "Other:kind")
    )
    client = client_for(unsupported(), data)
    expected = [
        dict(
            rule=uid,
            object_type=kind,
            infobase_name="База",
            rule_type="always",
            application_ext="",
            priority="7",
        )
        for uid, kind in [(Y, "001"), (X, ""), (C, "Other:kind")]
    ]
    if normalized:
        monkeypatch.setattr(onec_rule, "_client", lambda profile: client)
        assert onec_rule.list_(C, S, auth="operator") == expected
    else:
        assert rules.rules(client, C, S, auth="operator") == [
            {k.replace("_", "-"): v for k, v in row.items()} for row in expected
        ]
    client.auth.assert_called_once_with("operator")
    assert client.run.call_args_list == [call(VERSIONED), call(LIST)]


def modern(uid=X, kind="always", active="yes"):
    return (
        f"rule : {uid}\nobject-variant : connection\nservice : -1\n"
        f"rule-type : {kind}\ninfobase-name : \napplication-ext : \npriority : 0\nactive : {active}\n\n"
    )


@pytest.mark.parametrize(
    "data",
    [
        legacy(extra="object-variant : connection\n"),
        legacy(extra="service : -1\n"),
        legacy(extra="active : yes\n"),
        legacy(extra=f"cluster : {S}\n"),
        legacy(extra=f"server : {C}\n"),
        legacy(extra=f"rule-id : {Y}\n"),
        legacy(extra=f"rule-uuid : {Y}\n"),
        legacy(extra=f"cluster-id : {S}\n"),
        legacy(extra=f"server-uuid : {C}\n"),
        legacy(extra="position : 1\n"),
        legacy(extra="object_type : 7\n"),
        legacy() + legacy(X.upper()),
        legacy() + modern(Y),
        modern(Y) + legacy(),
        legacy().replace("object-type : \n", ""),
        legacy().replace("infobase-name : База\n", ""),
        legacy().replace("application-ext : \n", ""),
        legacy().replace("always", "private"),
        legacy().replace("priority : 7", "priority : private"),
        legacy() + "data-version : 01",
    ],
)
def test_ambiguous_plain_inventory_is_not_partially_returned(data):
    client = client_for(unsupported(), data)
    with pytest.raises(transport.SettingsError) as error:
        rules.rules(client, C, S)
    assert "private" not in str(error.value)
    assert client.run.call_args_list == [call(VERSIONED), call(LIST)]


@pytest.mark.parametrize(
    "field",
    [
        "infobase",
        "info_base",
        "infobase-id",
        "infobase_uuid",
        "process",
        "session",
        "connection",
        "manager",
        "setting",
        "storage",
        "private-uuid",
    ],
)
def test_legacy_inventory_rejects_extra_identities_without_echoing_fields(field):
    data = legacy() + legacy(Y, extra=f"{field} : {S}\npwd : private\n")
    client = client_for(unsupported(), data)
    with pytest.raises(
        transport.SettingsError, match="Unexpected legacy rule format"
    ) as error:
        rules.rules(client, C, S)
    assert "private" not in str(error.value)
    assert S not in str(error.value)
    assert client.run.call_args_list == [call(VERSIONED), call(LIST)]


@pytest.mark.parametrize(
    "bad",
    [
        legacy(),
        legacy() + "data-version : 01",
        transport.CommandError("RAC_AUTH: denied"),
    ],
)
def test_no_plain_retry_for_malformed_versioned_results_or_auth_errors(bad):
    client = client_for(bad)
    with pytest.raises((transport.SettingsError, transport.CommandError)):
        rules.rules(client, C, S)
    assert client.run.call_args_list == [call(VERSIONED)]


@pytest.mark.parametrize("test", [True, False])
def test_management_never_downgrades_even_for_empty_target(test):
    client = client_for(unsupported())
    with pytest.raises(transport.VersionFlagUnsupported):
        rules.rules_managed(client, C, S, [], prune=True, test=test)
    assert client.run.call_args_list == [call(VERSIONED)]


def test_unversioned_readback_cannot_authorize_another_edit():
    client = client_for("data-version : 01", f"rule : {X}", unsupported())
    with pytest.raises(transport.CommandError, match="RULE_UNCONFIRMED"):
        rules.rules_managed(
            client, C, S, [{"rule-type": "always"}, {"rule-type": "never"}], test=False
        )
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "insert",
        "list",
    ]
    assert client.run.call_args_list[-1] == call(VERSIONED)


@pytest.mark.parametrize(
    "code",
    ["RAC_CONFLICT", "RAC_AUTH_CLUSTER", "RAC_UNSUPPORTED", "RAC_VERSION_REQUIRED"],
)
def test_rejected_insert_cannot_adopt_another_writers_row_and_prune(code):
    old = modern(X)
    other = modern(Y, "never", "no")
    client = client_for(
        old + "data-version : 01",
        transport.CommandError(code + ": private"),
        other + old + "data-version : 02",
        "",
        other + "data-version : 03",
    )
    with pytest.raises(transport.CommandError, match=code) as error:
        rules.rules_managed(
            client, C, S, [{"rule-type": "never"}], prune=True, test=False
        )
    assert "private" not in str(error.value)
    assert [c.args[0][1] for c in client.run.call_args_list] == ["list", "insert"]


def test_rejection_after_progress_keeps_verified_prefix_without_retry():
    client = client_for(
        "data-version : 01",
        f"rule : {X}",
        modern() + "data-version : 02",
        transport.CommandError("RAC_CONFLICT: private"),
        modern() + "data-version : 02",
    )
    with pytest.raises(
        transport.CommandError, match="RAC_CONFLICT.*1 of 2 steps verified"
    ) as error:
        rules.rules_managed(
            client, C, S, [{"rule-type": "always"}, {"rule-type": "never"}], test=False
        )
    assert "private" not in str(error.value)
    assert client.run.call_count == 4


@pytest.mark.parametrize("test", [True, False])
def test_prune_does_not_choose_between_pending_and_active_twins(test):
    pending = modern(X, active="no")
    active = modern(Y)
    client = client_for(
        pending + active + "data-version : 01", "", pending + "data-version : 02"
    )
    with pytest.raises(transport.SettingsError, match="Ambiguous"):
        rules.rules_managed(
            client, C, S, [{"rule-type": "always"}], prune=True, test=test
        )
    assert client.run.call_args_list == [call(VERSIONED)]


def test_prune_rechecks_active_twins_after_verified_removal():
    pending = modern(X, active="no")
    active = modern(Y)
    client = client_for(
        modern(X) + active + modern(C, "never") + "data-version : 01",
        "",
        pending + active + "data-version : 02",
        "",
        pending + "data-version : 03",
    )
    with pytest.raises(
        transport.CommandError, match="RULE_CONFLICT.*1 of 2 steps verified"
    ):
        rules.rules_managed(
            client, C, S, [{"rule-type": "always"}], prune=True, test=False
        )
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "remove",
        "list",
    ]
    assert "--rule=" + C in client.run.call_args_list[1].args[0]


def test_prune_duplicate_with_same_status_still_keeps_first_uuid():
    client = client_for(modern(X) + modern(Y) + "data-version : 01")
    plan = rules.rules_managed(client, C, S, [{"rule-type": "always"}], prune=True)
    assert plan["operations"] == [["remove", 1, Y]]


@pytest.mark.parametrize("plain", [False, True])
def test_modern_inventory_keeps_its_own_schema(plain):
    client = (
        client_for(unsupported(), modern())
        if plain
        else client_for(modern() + "data-version : 01")
    )
    assert rules.rules(client, C, S) == [
        {
            "rule": X,
            "active": "yes",
            "object-variant": "connection",
            "rule-type": "always",
            "application-ext": "",
            "infobase-name": "",
            "priority": "0",
        }
    ]
    assert client.run.call_args_list == (
        [call(VERSIONED), call(LIST)] if plain else [call(VERSIONED)]
    )


def test_legacy_type_is_not_a_write_option():
    client = client_for()
    from saltext.onec.utils.errors import InvocationError

    with pytest.raises(InvocationError):
        rules.rules_managed(
            client, C, S, [{"object-type": "001", "rule-type": "auto"}], test=False
        )
    client.run.assert_not_called()


def test_windows_rule_pair_preserves_priority_and_selectors(monkeypatch):
    # Sanitized 8.5.1.1423 rows; no activation field or numeric service ID.
    raw = (
        f"rule : {Y}\r\nobject-type : LicenseService\r\ninfobase-name : \r\n"
        "rule-type : always\r\napplication-ext : \r\npriority : 7\r\n\r\n"
        f"rule : {X}\r\nobject-type : \r\ninfobase-name : Trial\r\n"
        "rule-type : never\r\napplication-ext : \r\npriority : 3\r\n"
    )
    client = client_for(unsupported(), raw, unsupported(), raw, unsupported())
    monkeypatch.setattr(onec_rule, "_client", lambda profile: client)
    expected = [
        dict(
            rule=Y,
            object_type="LicenseService",
            infobase_name="",
            rule_type="always",
            application_ext="",
            priority="7",
        ),
        dict(
            rule=X,
            object_type="",
            infobase_name="Trial",
            rule_type="never",
            application_ext="",
            priority="3",
        ),
    ]
    assert onec_rule.list_(C, S) == expected
    assert onec_rule.info(C, S, X) == expected[1]
    with pytest.raises(transport.VersionFlagUnsupported):
        onec_rule.pending(C, S)
    assert client.run.call_args_list == [call(VERSIONED), call(LIST)] * 2 + [
        call(VERSIONED)
    ]
