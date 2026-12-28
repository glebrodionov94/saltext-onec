"""Synthetic old RAC replies exercise opt-in and fail-closed writes."""

import sys
from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_rule as api
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

C = "12345678-1234-1234-1234-123456789abc"
S = "22345678-1234-1234-1234-123456789abc"
A = "32345678-1234-1234-1234-123456789abc"
B = "42345678-1234-1234-1234-123456789abc"
D = "52345678-1234-1234-1234-123456789abc"
BUILD = "8.5.1.1423"
LINUX_BUILD = "8.3.27.1559"
OLD = VersionFlagUnsupported("RAC_VERSION_REQUIRED: --get-data-version")
SERVICE = "name : LicenseService\ndescr : Сервис лицензирования\n"
FLAGS = ["--cluster=" + C, "--server=" + S, "--cluster-user=reader"]
RULE = {"object_type": "", "rule_type": "never", "priority": 7}
LICENSE = {"object_type": "LicenseService", "rule_type": "always", "priority": 5}
OPT = dict(cluster=C, server=S, allow_unversioned=True, test=False)


def row(uid=A, kind="", action="never", priority=7, extra=""):
    return f"rule : {uid}\nobject-type : {kind}\ninfobase-name : \nrule-type : {action}\napplication-ext : \npriority : {priority}\n{extra}\n"


ONE = row()
TWO = row(B, "LicenseService", "always", 5)


@pytest.fixture
def fake(private_minion, monkeypatch):
    obj = Mock()
    obj.auth.return_value = FLAGS[2:]
    monkeypatch.setattr(api, "_client", lambda profile: obj)
    return obj


def calls(fake):
    return [c.args[0] for c in fake.run.call_args_list]


def writes(fake):
    return [a for a in calls(fake) if a[0] == "rule" and a[1] not in ("list", "info")]


def test_old_insert_preflight_and_check_exact_scope(fake):
    fake.run.side_effect = [OLD, BUILD, BUILD, "", "", "rule : " + A, ONE]
    change = api.ensure(**OPT, **RULE)
    assert change["unversioned"] is True
    assert change["new"] == [
        dict(RULE, priority="7", infobase_name="", application_ext="")
    ]
    listing = ["rule", "list", *FLAGS]
    assert calls(fake)[0] == [*listing, "--get-data-version"]
    assert calls(fake)[3:5] == [listing, listing] and calls(fake)[-1] == listing
    (write,) = writes(fake)
    assert write[:2] == ["rule", "insert"] and set(write[2:]) == set(
        FLAGS + ["--position=0", "--rule-type=never", "--priority=7"]
    )


@pytest.mark.parametrize("value", [None, 1, "true", {}, []])
def test_only_boolean_opt_in(fake, value):
    with pytest.raises(InvocationError):
        api.ensure(C, S, **RULE, allow_unversioned=value, test=False)
    fake.run.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        CommandError("RAC_AUTH"),
        CommandError("RAC_TIMEOUT"),
        CommandError("RAC_UNSUPPORTED"),
        ONE,
        "",
    ],
)
def test_only_typed_refusal_allows_plain(fake, reply):
    fake.run.side_effect = [reply]
    with pytest.raises((CommandError, SettingsError)):
        api.remove(**OPT, **RULE)
    assert len(calls(fake)) == 1 and not writes(fake)


@pytest.mark.parametrize(
    "before,after",
    [
        ("8.5.4.2072", BUILD),
        (BUILD, "8.3.24.1"),
        (BUILD, ""),
        (BUILD, LINUX_BUILD),
        (LINUX_BUILD, BUILD),
        ("8.3.27.1560", "8.3.27.1560"),
        ("8.5.1.1424", "8.5.1.1424"),
    ],
)
def test_untested_pair_is_denied(fake, before, after, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    fake.run.side_effect = [OLD, before, after]
    with pytest.raises(SettingsError, match="RULE_BUILD"):
        api.remove(**OPT, **RULE)
    assert [args[0] for args in calls(fake)] in (
        ["rule", "--version"],
        ["rule", "--version", "agent"],
    )
    assert not writes(fake)


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_83_requires_linux_rac(fake, monkeypatch, platform):
    monkeypatch.setattr(sys, "platform", platform)
    fake.run.side_effect = [OLD, LINUX_BUILD, LINUX_BUILD]
    with pytest.raises(SettingsError, match="RULE_BUILD"):
        api.remove(**OPT, **RULE)
    assert not writes(fake)


def test_83_requires_explicit_opt_in(fake):
    fake.run.side_effect = [OLD]
    with pytest.raises(VersionFlagUnsupported):
        api.remove(C, S, **RULE, test=False)
    assert calls(fake) == [["rule", "list", *FLAGS, "--get-data-version"]]


@pytest.mark.parametrize(
    "other",
    [
        ONE + TWO,
        TWO + ONE,
        "",
        row(B),
        row(priority=6),
        row(action="auto"),
        row(extra="server : " + C + "\n"),
        CommandError("RAC_TIMEOUT"),
    ],
)
def test_never_write_after_drift_or_read_failure(fake, other):
    fake.run.side_effect = [OLD, BUILD, BUILD, ONE, other]
    with pytest.raises((SettingsError, CommandError)):
        api.remove(**OPT, **RULE)
    assert not writes(fake)


@pytest.mark.parametrize(
    "reply",
    [
        CommandError("RAC_TIMEOUT"),
        CommandError("RAC_CONFLICT"),
        "rule : " + B,
        "data-version : abc",
        "private invalid",
    ],
)
def test_uncertain_ack_stops_before_prune(fake, reply):
    peer = row(D, action="auto")
    fake.run.side_effect = [OLD, BUILD, BUILD, peer, peer, reply, ONE + peer]
    with pytest.raises((SettingsError, CommandError), match="0 of 2") as e:
        api.reconcile(**OPT, rules=[RULE], prune=True)
    assert "private" not in str(e.value)
    assert [a[1] for a in writes(fake)] == ["insert"]


def test_revalidate_between_steps(fake):
    peer = row(D, action="auto")
    fake.run.side_effect = [
        OLD,
        BUILD,
        BUILD,
        peer,
        peer,
        "rule : " + A,
        ONE + peer,
        ONE + row(B, action="auto"),
    ]
    with pytest.raises((SettingsError, CommandError), match="1 of 2"):
        api.reconcile(**OPT, rules=[RULE], prune=True)
    assert [a[1] for a in writes(fake)] == ["insert"]


@pytest.mark.parametrize(
    "bad",
    [
        row(extra="pwd : private\n"),
        ONE + row(B),
        ONE + row(A, action="auto"),
        ONE + "data-version : abcdef12\n",
        row(kind="001"),
        row(priority="07"),
        ONE.replace("object-type : ", "object-variant : connection"),
        row(extra="active : no\n"),
        row(extra="position : 1\n"),
    ],
)
def test_do_not_modify_unverified_formats(fake, bad):
    fake.run.side_effect = [OLD, BUILD, BUILD, bad, bad]
    with pytest.raises(SettingsError) as e:
        api.reconcile(**OPT, rules=[], prune=True)
    assert "private" not in str(e.value) and not writes(fake)


def test_no_uuid_substitution_after_move(fake):
    peer = row(D, action="auto").replace("infobase-name : ", "infobase-name : peer")
    fake.run.side_effect = [
        OLD,
        BUILD,
        BUILD,
        ONE + peer,
        ONE + peer,
        "",
        peer + row(B),
    ]
    with pytest.raises(CommandError, match="0 of 1"):
        api.ensure(**OPT, **RULE, position=1)
    assert len(writes(fake)) == 1 and "--priority=7" in writes(fake)[0]


def test_verified_list_stays_versioned(fake):
    fake.run.side_effect = [
        "data-version : aa",
        "rule : " + A,
        ONE.replace("priority : 7", "priority : 7\nactive : no") + "data-version : bb",
    ]
    changed = api.ensure(**OPT, **RULE)
    assert "unversioned" not in changed and "--data-version=aa" in writes(fake)[0]


def test_dry_read_no_write(fake):
    fake.run.side_effect = [OLD, BUILD, BUILD, ONE, ONE]
    change = api.remove(C, S, **RULE, allow_unversioned=True)
    assert change["unversioned"] and not writes(fake)


@pytest.mark.parametrize("reply", [ONE, CommandError("RAC_TIMEOUT"), row(B)])
def test_a_single_blank_after_removing_last_rule_is_not_confirmation(fake, reply):
    fake.run.side_effect = [OLD, BUILD, BUILD, ONE, ONE, "", "", reply]
    with pytest.raises(CommandError, match="0 of 1"):
        api.remove(**OPT, **RULE)
    assert len(writes(fake)) == 1


@pytest.mark.parametrize(
    "reply",
    [
        SERVICE.replace("Сервис лицензирования", "another service"),
        SERVICE + "\n" + SERVICE,
        "",
        SERVICE + "cluster : " + S,
        SERVICE + "type : 0",
        SERVICE + "name : spoof",
    ],
)
def test_legacy_license_name_requires_confirmation(fake, reply):
    fake.run.side_effect = [OLD, BUILD, BUILD, "", reply, "", "rule : " + B, TWO]
    with pytest.raises(SettingsError):
        api.ensure(**OPT, **LICENSE)
    assert not writes(fake)


def test_legacy_license_nonnumeric_selector(fake):
    fake.run.side_effect = [OLD, BUILD, BUILD, "", SERVICE, "", "rule : " + B, TWO]
    assert api.ensure(**OPT, **LICENSE)["unversioned"]
    (write,) = writes(fake)
    assert "--object-type=LicenseService" in write
    assert not any(
        opt.startswith(("--data-version=", "--service=", "--object-variant="))
        for opt in write
    )


def test_legacy_current_never_interprets_missing_as_same_after_drift(fake):
    fake.run.side_effect = [OLD, BUILD, BUILD, "", ONE]
    with pytest.raises(CommandError, match="RULE_CONFLICT"):
        api.remove(**OPT, **RULE)
    assert not writes(fake)


@pytest.mark.parametrize(
    "bad",
    [
        {"object_variant": "connection"},
        {"object_type": "001"},
        {"object_variant": "service", "service": 0},
        {"object_type": "", "service": 0},
        {},
    ],
)
def test_unversioned_does_not_translate_other_selectors(fake, bad):
    fake.run.side_effect = [OLD, BUILD, BUILD, ""]
    with pytest.raises(InvocationError):
        api.reconcile(**OPT, rules=[dict(bad, rule_type="never")])
    assert not writes(fake)


def test_preflight_denial_preserves_prefix_and_code(fake):
    from saltext.onec.utils.errors import PartialChangeError

    peer = row(D, action="auto")
    fake.run.side_effect = [
        OLD,
        BUILD,
        BUILD,
        peer,
        peer,
        "rule : " + A,
        ONE + peer,
        SettingsError("RAC_ACCESS_DENIED: CANARY"),
    ]
    with pytest.raises(PartialChangeError, match="RAC_ACCESS_DENIED.*1 of 2") as exc:
        api.reconcile(**OPT, rules=[RULE], prune=True)
    assert exc.value.changes == {
        "rules": {"operations": [{"action": "insert", "position": 0, "rule": A}]}
    }
    assert "CANARY" not in str(exc.value)
    assert [a[1] for a in writes(fake)] == ["insert"]
