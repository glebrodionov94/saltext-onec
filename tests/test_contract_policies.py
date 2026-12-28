"""Offline RAC contract checks for resource policies and security profiles."""

from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_counter as counter
from saltext.onec.modules import onec_limit as limit
from saltext.onec.modules import onec_profile as profile
from saltext.onec.utils.errors import CommandError, InvocationError, SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
V = "data-version : 01"
COUNT = (
    "name : monitor\ncollection-time : 60\ngroup : users\nfilter-type : all\nfilter :\nduration : analyze\ncpu-time : not-analyze\n\n"
    + V
)
BOUND = (
    "name : observe\naction : none\ncounter : monitor\nduration : 120\ncpu-time : 0\n\n"
    + V
)


@pytest.fixture
def rac(monkeypatch, private_minion):
    client = Mock()
    client.auth.return_value = []
    for mod in (counter, limit, profile):
        monkeypatch.setattr(mod, "_Client", lambda *_: client)
    return client.run


@pytest.mark.parametrize(
    "row,source",
    [
        (BOUND.replace("none", "interrupt-session"), COUNT),
        (BOUND.replace("counter : monitor", "counter :"), COUNT),
        (BOUND, V),
        (BOUND.replace("cpu-time : 0", "cpu-time : 1"), COUNT),
    ],
)
def test_limit_noop_checks_policy_and_all_dependencies(rac, row, source):
    rac.side_effect = [row, source]
    with pytest.raises(SettingsError, match="LIMIT_"):
        limit.update("observe", C, {"duration": 120}, test=False)
    assert all(c.args[0][1] == "list" for c in rac.call_args_list)


def test_bound_counter_noop_skips_write_guard(rac):
    rac.side_effect = [COUNT, BOUND]
    assert counter.update("monitor", C, {"duration": True}, test=False) == {}
    assert rac.call_count == 1


PROFILE = "name : locked\npriv : yes\nconfig : no\ndescr : SECRET\n" + V
SELECTED = COUNT.replace("all\nfilter :", "all-selected\nfilter : SECRET")


@pytest.mark.parametrize("row", [COUNT, SELECTED])
def test_counter_projection_roundtrip(rac, row):
    rac.side_effect = [row, row]
    result = counter.list_(C)[0]
    assert result["cpu_time"] == "not-analyze" and "SECRET" not in str(result)
    settings = result["settings"]
    assert settings["duration"] is True and settings["cpu_time"] is False
    assert settings["collection_time"] == 60 and settings["group"] == "users"
    assert ("filter_type" in settings) == (row == COUNT)
    assert counter.update(result["name"], C, settings) == {}
    assert rac.call_count == 2


def test_limit_projection_roundtrip(rac):
    row = BOUND.replace("name :", "error-message : SECRET\nname :")
    rac.side_effect = [row, row, COUNT]
    result = limit.list_(C)[0]
    assert result["duration"] == "120" and "SECRET" not in str(result)
    assert result["settings"] == {
        "duration": 120,
        "cpu_time": 0,
        "action": "none",
        "counter": "monitor",
    }
    assert limit.update(result["name"], C, result["settings"]) == {}
    assert rac.call_count == 3


def test_profile_projection_and_diff(rac):
    rac.side_effect = [PROFILE, PROFILE, PROFILE]
    result = profile.info("locked", C)
    assert result["priv"] == "yes" and "SECRET" not in str(result)
    assert result["settings"] == {"config": False}
    assert profile.update(result["name"], C, result["settings"]) == {}
    change = profile.update("locked", C, {"config": False, "priv": False})
    assert change == {
        "updated": "locked",
        "fields": {"priv": {"old": True, "new": False}},
    }


@pytest.mark.parametrize(
    "row,api",
    [
        (COUNT.replace("analyze", "unexpected"), counter),
        (BOUND.replace("120", "-1"), limit),
    ],
)
def test_invalid_provider_projection(rac, row, api):
    rac.return_value = row
    with pytest.raises(SettingsError, match="POLICY_SCHEMA"):
        api.list_(C)


OTHER_METRICS = "memory read write duration-dbms dbms-bytes service call number-of-active-sessions number-of-sessions".split()


def complete(row, default):
    return row.replace(
        "\n\n" + V,
        "\n" + "".join(f"{key} : {default}\n" for key in OTHER_METRICS) + "\n" + V,
    )


@pytest.mark.parametrize(
    "api,row,name,settings",
    [
        (counter, COUNT, "monitor", {"cpu_time": True}),
        (limit, BOUND, "observe", {"duration": 121}),
        (
            limit,
            complete(BOUND, "0").replace("cpu-time : 0", "cpu-time : 2147483648"),
            "observe",
            {"duration": 121},
        ),
        (
            counter,
            complete(COUNT, "not-analyze").replace("group : users", "group : bogus"),
            "monitor",
            {"cpu_time": True},
        ),
    ],
)
def test_unsafe_replacement_stops_before_write(rac, api, row, name, settings):
    rac.side_effect = [row, V if api is counter else COUNT, "", row]
    with pytest.raises(SettingsError, match="POLICY_SCHEMA"):
        api.update(name, C, settings, test=False)
    assert rac.call_count == 1


def test_limit_diff_repeat_preserves_metrics(rac):
    row = complete(BOUND, "0")
    after = row.replace("120", "121")
    rac.side_effect = [row, COUNT, row, COUNT, "", after, after, COUNT]
    args = ("observe", C, {"duration": 121, "cpu_time": 0})
    plan = limit.update(*args)
    assert plan == {
        "updated": "observe",
        "fields": {"duration": {"old": 120, "new": 121}},
    }
    assert limit.update(*args, test=False) == plan
    assert limit.update(*args, test=False) == {}
    writes = [c.args[0] for c in rac.call_args_list if c.args[0][1] == "update"]
    assert len(writes) == 1 and "--cpu-time=0" in writes[0]


def test_counter_sensitive_diff(rac):
    row = complete(SELECTED, "not-analyze").replace("name :", "descr : SECRET\nname :")
    rac.side_effect = [row, V]
    plan = counter.update(
        "monitor", C, {"duration": True, "cpu_time": True, "descr": "SECRET2"}
    )
    assert plan["fields"] == {
        "cpu_time": {"old": False, "new": True},
        "descr": {"old": "<redacted>", "new": "<redacted>"},
    }
    assert "SECRET" not in str(plan)


@pytest.mark.parametrize(
    "fn,args",
    [
        (counter.update, ("monitor", C, {"duration": 1})),
        (counter.update, ("monitor", C, {"descr": None})),
        (counter.ensure, ("monitor", C, {"group": "wrong"})),
        (limit.update, ("observe", C, {"duration": False})),
        (profile.update, ("locked", C, {"config": True})),
        (profile.info, ("", C)),
        (profile.acl, ("locked", C, "unknown")),
        (profile.revoke, ("locked", C, "com", "tool", "tool", "xyz")),
        (profile.ensure_hash, ("locked", C, "module", "tool", "SECRET", "tool", "01")),
        (limit.remove, ("observe", C, "wrong")),
    ],
)
def test_invalid_input_rejected_without_rac(rac, fn, args):
    with pytest.raises(InvocationError) as err:
        fn(*args)
    assert "SECRET" not in str(err.value)
    rac.assert_not_called()


MODULE = "name : locked\nmodule : list\n" + V
ENTRY = "name : tool\nhash : SECRET\n\n" + V
HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


@pytest.mark.parametrize(
    "fn,args,reads,code",
    [
        (counter.remove, ("monitor", C, "monitor"), [COUNT, V], "POLICY"),
        (profile.update, ("locked", C, {"priv": False}), [PROFILE], "PROFILE"),
        (profile.ensure, ("locked", C), ["", ""], "PROFILE"),
        (
            profile.revoke,
            ("locked", C, "module", "tool", "tool", "01"),
            [MODULE, ENTRY],
            "PROFILE",
        ),
        (
            profile.ensure_hash,
            ("locked", C, "module", "tool", HASH, "tool", "01"),
            [MODULE, V],
            "PROFILE",
        ),
    ],
)
@pytest.mark.parametrize(
    "write,read",
    [
        ("", SettingsError("RAC_PARSE: SECRET")),
        (CommandError("RAC_TIMEOUT"), CommandError("RAC_AUTH: SECRET")),
    ],
)
def test_readback_failure_not_refusal(rac, fn, args, reads, code, write, read):
    rac.side_effect = [*reads, write, read]
    with pytest.raises(CommandError, match=f"^{code}_UNCONFIRMED:") as err:
        fn(*args, test=False)
    assert "SECRET" not in str(err.value) and not hasattr(err.value, "changes")
    assert rac.call_count == len(reads) + 2


BOTH = MODULE.replace("name : locked", "name : locked\napp : list\npriv : yes")
PEER = "name : unchanged\nwild : SECRET\n\n" + V


@pytest.mark.parametrize("op", ["grant", "revoke", "restrict"])
def test_peer_acl_drift_is_not_success(rac, op):
    from saltext.onec.utils.errors import PartialChangeError

    changed_peer = PEER.replace("SECRET", "SECRET2")
    if op == "restrict":
        fn, args = profile.update, ("locked", C, {"priv": False})
        replies = [BOTH, PEER, V, "", BOTH.replace("yes", "no"), changed_peer, V]
        confirmed = {
            "updated": "locked",
            "fields": {"priv": {"old": True, "new": False}},
        }
    elif op == "grant":
        fn, args = (
            profile.ensure_hash,
            ("locked", C, "module", "tool", HASH, "tool", "01"),
        )
        replies = [BOTH, V, PEER, "", BOTH, ENTRY.replace("SECRET", HASH), changed_peer]
        confirmed = {"granted": "tool", "category": "module"}
    else:
        fn, args = profile.revoke, ("locked", C, "module", "tool", "tool", "01")
        replies = [BOTH, ENTRY, PEER, "", BOTH, V, changed_peer]
        confirmed = {"revoked": "tool", "category": "module"}
    rac.side_effect = replies
    with pytest.raises(PartialChangeError, match="PROFILE_CONFLICT") as err:
        fn(*args, test=False)
    assert err.value.changes == confirmed
    assert "SECRET" not in str(err.value)
    assert rac.call_count == len(replies)


def test_peer_version_mismatch_before_write(rac):
    rac.side_effect = [BOTH, ENTRY, PEER.replace("01", "02")]
    with pytest.raises(SettingsError, match="RAC_VERSION_CONFLICT"):
        profile.revoke("locked", C, "module", "tool", "tool", "01", test=False)
    assert all("remove" not in call.args[0] for call in rac.call_args_list)


@pytest.mark.parametrize("op", ["restrict", "grant", "revoke"])
def test_preview_checks_visible_peer_acls(rac, op):
    other = PEER.replace("01", "02")
    rac.side_effect = (
        [BOTH, other]
        if op == "restrict"
        else [BOTH, V if op == "grant" else ENTRY, other]
    )
    with pytest.raises(SettingsError, match="RAC_VERSION_CONFLICT"):
        if op == "restrict":
            profile.update("locked", C, {"priv": False})
        elif op == "grant":
            profile.ensure_hash("locked", C, "module", "tool", HASH, "tool", "01")
        else:
            profile.revoke("locked", C, "module", "tool", "tool", "01")
    assert all("list" in call.args[0] for call in rac.call_args_list)


def test_invalid_provider_binding_is_not_a_caller_error(rac):
    rac.side_effect = [complete(BOUND, "0").replace("counter : monitor", "counter :")]
    with pytest.raises(SettingsError, match="LIMIT_PROTECTED"):
        limit.update("observe", C, {"duration": 121})


def test_profile_only_writes_changed_flags(rac):
    rac.side_effect = [PROFILE, "", PROFILE.replace("yes", "no")]
    profile.update("locked", C, {"config": False, "priv": False}, test=False)
    assert "--config=no" not in rac.call_args_list[1].args[0]


def test_same_category_peer_drift_preserves_only_verified_revoke(rac, monkeypatch):
    from saltext.onec.states import onec_profile as state

    monkeypatch.setattr(state, "__salt__", {"onec_profile.revoke": profile.revoke})
    monkeypatch.setattr(state, "__opts__", {**profile.__opts__, "test": False})
    rac.side_effect = [
        MODULE,
        "name : other\nhash : SECRET2\n\n" + ENTRY,
        "",
        MODULE,
        V,
    ]
    result = state.acl_absent(
        name="locked",
        cluster=C,
        category="module",
        entry="tool",
        confirm="tool",
        expected_data_version="01",
    )
    assert result["result"] is False and "SECRET" not in str(result)
    assert result["changes"] == {"revoked": "tool", "category": "module"}, result
    assert "PROFILE_CONFLICT" in result["comment"]


def test_renamed_entry_not_confirmed_as_revoked(rac):
    rac.side_effect = [MODULE, ENTRY, "", MODULE, ENTRY.replace("tool", "Tool")]
    with pytest.raises(CommandError, match="PROFILE_UNCONFIRMED") as err:
        profile.revoke("locked", C, "module", "tool", "tool", "01", test=False)
    assert not hasattr(err.value, "changes")


@pytest.mark.parametrize(
    "fn,args,reads",
    [
        (
            counter.update,
            ("monitor", C, {"duration": False}),
            [complete(COUNT, "not-analyze"), V],
        ),
        (
            limit.update,
            ("observe", C, {"duration": 121}),
            [complete(BOUND, "0"), COUNT],
        ),
        (profile.update, ("locked", C, {"priv": False}), [BOTH, PEER, V]),
        (
            profile.revoke,
            ("locked", C, "module", "tool", "tool", "01"),
            [BOTH, ENTRY, PEER],
        ),
        (
            profile.ensure_hash,
            ("locked", C, "module", "tool", HASH, "tool", "01"),
            [BOTH, V, PEER],
        ),
    ],
)
def test_explicit_refusal_not_reconciled(rac, fn, args, reads):
    rac.side_effect = [*reads, CommandError("RAC_AUTH")]
    with pytest.raises(CommandError, match="^RAC_AUTH$"):
        fn(*args, test=False)
    assert rac.call_count == len(reads) + 1
    assert any(v in rac.call_args.args[0] for v in ("update", "remove"))


def test_missing_thresholds_cannot_prove_limit_binding(rac):
    rac.side_effect = [
        "name : observe\naction : none\ncounter : monitor\n\n" + V,
        COUNT,
    ]
    with pytest.raises(SettingsError, match="POLICY_SCHEMA"):
        limit.update("observe", C, {"action": "none"}, test=False)
    assert all(c.args[0][1] == "list" for c in rac.call_args_list)


def test_protected_limit_inventory_is_read_only(rac):
    rac.return_value = BOUND.replace("none", "interrupt-session")
    row = limit.list_(C)[0]
    assert row["action"] == "interrupt-session" and row["settings"] == {}


def test_counter_current_call_and_zero_threshold(rac):
    row = COUNT.replace("60", "current-call")
    rac.side_effect = [row, row, BOUND, COUNT]
    settings = counter.list_(C)[0]["settings"]
    assert settings["collection_time"] == "current-call"
    assert counter.update("monitor", C, settings) == {}
    assert limit.update("observe", C, {"cpu_time": 0}) == {}


def test_counter_create_hidden_fields(rac):
    rac.return_value = V
    plan = counter.ensure(
        "monitor",
        C,
        {
            "collection_time": 60,
            "group": "users",
            "filter_type": "all-selected",
            "filter": "SECRET",
            "descr": "SECRET2",
            "duration": True,
        },
    )
    assert "SECRET" not in str(plan)
    assert plan["fields"]["duration"] == {"old": None, "new": True}
    assert plan["fields"]["filter"]["new"] == "<redacted>"
