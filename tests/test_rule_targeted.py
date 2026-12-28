"""Targeted TNF operations with synthetic RAC snapshots."""

from unittest.mock import Mock, call

import pytest

from saltext.onec.clients import rules
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionConflict,
    VersionFlagUnsupported,
)

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
X = "abcdef01-1234-4321-8123-123456789ab1"
Y = "abcdef01-1234-4321-8123-123456789ab2"
Z = "abcdef01-1234-4321-8123-123456789ab3"
FLAGS = ["--cluster=" + C, "--server=" + S, "--cluster-user=reader"]
LIST = ["rule", "list", *FLAGS, "--get-data-version"]
V1 = "data-version : 01"
V2 = "data-version : 02"
SPEC = {
    "object-variant": "connection",
    "rule-type": "always",
    "infobase-name": "",
    "application-ext": "",
    "priority": "7",
}
PEER = {**SPEC, "infobase-name": "other"}


def rac(*answers):
    client = Mock()
    client.auth.return_value = FLAGS[-1:]
    client.run.side_effect = answers
    return client


def row(uid, spec=SPEC, active="yes"):
    record = dict(spec, rule=uid, active=active)
    return "".join(f"{k} : {v}\n" for k, v in record.items()) + "\n"


def test_info_uses_exact_uuid_in_validated_list():
    client = rac(row(X) + row(Y, active="no") + V1, row(X) + V2)
    assert rules.info(client, C, S, Y.upper(), auth="reader") == dict(
        SPEC, rule=Y, active="no"
    )
    client.auth.assert_called_once_with("reader")
    with pytest.raises(SettingsError, match="RAC_NOT_FOUND"):
        rules.info(client, C, S, Y)
    assert client.run.call_args_list == [call(LIST), call(LIST)]


def test_pending_preserves_rac_order():
    client = rac(row(Z, active="no") + row(Y) + row(X, PEER, "no") + V1, V2)
    assert rules.pending(client, C, S) == [
        dict(SPEC, rule=Z, active="no"),
        dict(PEER, rule=X, active="no"),
    ]
    assert rules.pending(client, C, S) == []


@pytest.mark.parametrize(
    "reply",
    [
        "",
        row(X),
        row(X).replace("active : yes\n", "") + V1,
        VersionFlagUnsupported("unsupported"),
    ],
)
def test_pending_requires_version_and_active_even_if_inventory_empty(reply):
    client = rac(reply, "")
    with pytest.raises((SettingsError, VersionFlagUnsupported)):
        rules.pending(client, C, S)
    assert client.run.call_args_list == [call(LIST)]


WILDCARD = {
    "object-type": "",
    "infobase-name": "",
    "rule-type": "always",
    "application-ext": "",
    "priority": "0",
}
CONNECTION = {**SPEC, "priority": "0"}
SERVICE = {**CONNECTION, "object-variant": "service", "service": "0"}


def test_versioned_wildcard_can_coexist_with_connection_and_service():
    data = row(X, WILDCARD, "no") + row(Y, CONNECTION) + row(Z, SERVICE) + V1
    client = rac(data, data)
    assert rules.rules(client, C, S) == [
        dict(WILDCARD, rule=X, active="no"),
        dict(CONNECTION, rule=Y, active="yes"),
        dict(SERVICE, rule=Z, active="yes"),
    ]
    assert (
        rules.rules_managed(
            client,
            C,
            S,
            [
                {"object-type": "", "rule-type": "always"},
                {"rule-type": "always"},
                SERVICE,
            ],
            test=False,
        )
        == {}
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"object-type": "0"},
        {"object-type": None},
        {"object-variant": "connection"},
        {"service": "-1"},
        {"object-variant": "service", "service": "0"},
    ],
)
def test_only_explicit_unmixed_empty_object_type_is_valid(extra):
    spec = {**WILDCARD, **extra}
    client = rac(row(X, spec) + V1)
    with pytest.raises(InvocationError):
        rules.rules_managed(client, C, S, [spec], test=False)
    client.run.assert_not_called()
    with pytest.raises(SettingsError):
        rules.rules(client, C, S)


def test_plain_wildcard_is_legacy_only_and_never_writable():
    legacy = row(X, WILDCARD).replace("active : yes\n", "")
    client = rac(
        VersionFlagUnsupported("unsupported"),
        legacy,
        VersionFlagUnsupported("unsupported"),
    )
    assert rules.info(client, C, S, X) == dict(WILDCARD, rule=X)
    with pytest.raises(VersionFlagUnsupported):
        rules.rules_managed(client, C, S, [WILDCARD], test=False)
    assert client.run.call_args_list == [call(LIST), call(LIST[:-1]), call(LIST)]


@pytest.mark.parametrize("position", [None, 0, 2])
def test_ensure_inserts_wildcard_without_object_options_or_pruning(position):
    peers = [row(Y, CONNECTION), row(Z, SERVICE)]
    before = "".join(peers) + V1
    at = 2 if position is None else position
    peers.insert(at, row(X, WILDCARD, "no"))
    after = "".join(peers) + V2
    client = rac(before, before, f"rule : {X}", after, after)
    spec = {"object-type": "", "rule-type": "always"}
    change = rules.ensure(client, C, S, spec, position=position)
    assert client.run.call_args_list == [call(LIST)]
    want = [CONNECTION, SERVICE]
    want.insert(at, WILDCARD)
    assert change == {
        "old": [CONNECTION, SERVICE],
        "new": want,
        "operations": [["insert", at, None]],
    }
    assert rules.ensure(client, C, S, spec, position=position, test=False) == change
    assert rules.ensure(client, C, S, spec, test=False) == {}
    assert client.run.call_args_list == [
        call(LIST),
        call(LIST),
        call(
            [
                "rule",
                "insert",
                *FLAGS,
                "--data-version=01",
                f"--position={at}",
                "--priority=0",
                "--rule-type=always",
            ]
        ),
        call(LIST),
        call(LIST),
    ]


@pytest.mark.parametrize("src,dest", [(0, 2), (2, 0)])
def test_move_only_target_uuid_across_duplicate_peers(src, dest):
    peers = [row(Y, PEER), row(Z, PEER, "no")]
    peers.insert(src, row(X))
    before = "".join(peers) + V1
    peers.insert(dest, peers.pop(src))
    after = "".join(peers) + V2
    client = rac(before, before, f"rule : {X}", after, after)
    spec = {"rule-type": "always", "priority": 7}
    assert rules.ensure(client, C, S, spec, test=False) == {}
    change = rules.ensure(client, C, S, spec, position=dest, test=False)
    assert change["operations"] == [["move", dest, X]]
    assert rules.ensure(client, C, S, spec, position=dest, test=False) == {}
    assert client.run.call_args_list == [
        call(LIST),
        call(LIST),
        call(
            [
                "rule",
                "update",
                *FLAGS,
                "--data-version=01",
                f"--position={dest}",
                "--rule=" + X,
                "--priority=7",
            ]
        ),
        call(LIST),
        call(LIST),
    ]


@pytest.mark.parametrize("pos", [-1, True, 0.0, "0", 1])
def test_position_integer_and_bounds(pos):
    for inventory in (V1, row(X) + V1):
        client = rac(inventory)
        with pytest.raises(
            SettingsError if type(pos) is int and pos == 1 else InvocationError,
            match="position",
        ):
            rules.ensure(client, C, S, SPEC, position=pos, test=False)
        assert client.run.call_args_list in ([], [call(LIST)])


@pytest.mark.parametrize(
    "other", [{**SPEC, "priority": "8"}, {**SPEC, "rule-type": "never"}]
)
@pytest.mark.parametrize("exact", ["", row(X)])
def test_ensure_refuses_conflicting_selector_even_with_an_exact_match(other, exact):
    client = rac(exact + row(Y, other) + V1)
    with pytest.raises(SettingsError, match="RULE_CONFLICT"):
        rules.ensure(client, C, S, SPEC, test=False)
    assert client.run.call_args_list == [call(LIST)]


@pytest.mark.parametrize(
    "peer",
    [
        PEER,
        {**SPEC, "application-ext": "other"},
        {**SPEC, "object-variant": "service", "service": "abc"},
    ],
)
def test_distinct_selector_is_not_a_conflict(peer):
    client = rac(row(X, peer) + V1)
    assert rules.ensure(client, C, S, SPEC)["operations"] == [["insert", 1, None]]


def test_service_identity_includes_opaque_service_id():
    client = rac(row(X, {**SERVICE, "service": "001"}) + V1)
    assert rules.ensure(client, C, S, SERVICE)["operations"] == [["insert", 1, None]]


@pytest.mark.parametrize("name", ["ensure", "remove"])
def test_only_one_exact_match_allowed_and_no_legacy_writes(name):
    op = getattr(rules, name)
    for active in ("yes", "no"):
        client = rac(row(X) + row(Y, active=active) + V1)
        with pytest.raises(SettingsError, match="Ambiguous"):
            op(client, C, S, SPEC, test=False)
        assert client.run.call_args_list == [call(LIST)]
    client = rac(VersionFlagUnsupported("unsupported"))
    with pytest.raises(VersionFlagUnsupported):
        op(client, C, S, SPEC, test=False)
    assert client.run.call_args_list == [call(LIST)]


@pytest.mark.parametrize("name", ["ensure", "remove"])
def test_invalid_target_or_test_rejected_before_io(name):
    op = getattr(rules, name)
    client = rac()
    for spec in (
        {},
        {"rule-type": "always", "rule": X},
        {"rule-type": "auto", "object-variant": "service"},
    ):
        with pytest.raises(InvocationError):
            op(client, C, S, spec, test=False)
    with pytest.raises(InvocationError):
        op(client, C, S, SPEC, test=0)
    client.run.assert_not_called()


def test_remove_exact_only_and_preserve_conflicting_peers():
    alt = {**SPEC, "rule-type": "never"}
    before = row(Y, alt) + row(X, active="no") + row(Z, CONNECTION) + V1
    after = row(Y, alt) + row(Z, CONNECTION) + V2
    client = rac(before, before, "", after, after)
    change = rules.remove(client, C, S, SPEC)
    assert change == {
        "old": [alt, SPEC, CONNECTION],
        "new": [alt, CONNECTION],
        "operations": [["remove", 1, X]],
    }
    assert client.run.call_args_list == [call(LIST)]
    assert rules.remove(client, C, S, SPEC, test=False) == change
    assert rules.remove(client, C, S, SPEC, test=False) == {}
    assert client.run.call_args_list == [
        call(LIST),
        call(LIST),
        call(["rule", "remove", *FLAGS, "--data-version=01", "--rule=" + X]),
        call(LIST),
        call(LIST),
    ]


@pytest.mark.parametrize("action", ["insert", "move", "remove"])
def test_reply_uuid_must_match_even_if_readback_looks_right(action):
    before = row(Y, PEER) + ("" if action == "insert" else row(X)) + V1
    after = ("" if action == "remove" else row(X)) + row(Y, PEER) + V2
    client = rac(before, f"rule : {Z}", after)
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED"):
        if action == "remove":
            rules.remove(client, C, S, SPEC, test=False)
        else:
            rules.ensure(client, C, S, SPEC, position=0, test=False)
    assert client.run.call_count == 3
    assert client.run.call_args_list[-1] == call(LIST)


def test_readback_verifies_peer_uuid_after_lost_reply_without_retry():
    client = rac(row(X) + row(Y, PEER) + V1, CommandError("lost"), row(Z, PEER) + V2)
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED"):
        rules.remove(client, C, S, SPEC, test=False)
    assert [c.args[0][1] for c in client.run.call_args_list] == [
        "list",
        "remove",
        "list",
    ]


def test_target_version_conflict_never_retried():
    client = rac(V1, VersionConflict("changed"))
    with pytest.raises(VersionConflict):
        rules.ensure(client, C, S, SPEC, test=False)
    assert [c.args[0][1] for c in client.run.call_args_list] == ["list", "insert"]


def test_native_version_only_move_and_remove_ack():
    start = row(X) + row(Y, PEER) + V1
    moved = row(Y, PEER) + row(X) + V2
    client = rac(start, V2 + "\n", moved, moved, V1 + "\n", row(Y, PEER) + V1)
    assert rules.ensure(client, C, S, SPEC, position=1, test=False)["operations"] == [
        ["move", 1, X]
    ]
    assert rules.remove(client, C, S, SPEC, test=False)["operations"] == [
        ["remove", 1, X]
    ]


@pytest.mark.parametrize(
    "reply", [V1, V2 + "\nrule : " + Y, "data-version : BAD!", V2 + "\nother : invalid"]
)
def test_native_refuse_conflicting_ack(reply):
    with pytest.raises(CommandError, match="RULE_UNCONFIRMED"):
        rules.remove(rac(row(X) + V1, reply, V2), C, S, SPEC, test=False)
