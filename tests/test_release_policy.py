import base64
from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_counter as counter
from saltext.onec.modules import onec_profile as profile
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

C = "12345678-1234-1234-1234-123456789abc"
V = "data-version : aa"
CFG = {
    "group": "users",
    "collection_time": 60,
    "filter_type": "all-selected",
    "filter": "test-person",
    "duration": True,
}

OTHER_METRICS = "memory read write duration-dbms dbms-bytes service call number-of-active-sessions number-of-sessions".split()
FILTERED = (
    "name : test\ngroup : users\ncollection-time : 60\nfilter-type : all-selected\nfilter : test-person\nduration : analyze\ncpu-time : not-analyze\n"
    + "".join(f"{key} : not-analyze\n" for key in OTHER_METRICS)
    + "\n"
    + V
)


@pytest.fixture
def rac(monkeypatch, private_minion):
    c = Mock()
    c.auth.return_value = []
    for mod in (counter, profile):
        monkeypatch.setattr(mod, "_Client", lambda *_: c)
    return c.run


@pytest.mark.parametrize("kind", ["all-selected", "all-but-selected"])
def test_filtered_counter_preserves_selection(rac, kind):
    row = FILTERED.replace("all-selected", kind)
    rac.side_effect = [
        V,
        "",
        row,
        row,
        row,
        V,
        "",
        row.replace("cpu-time : not-analyze", "cpu-time : analyze"),
    ]
    cfg = {**CFG, "filter_type": kind}
    assert "test-person" not in str(counter.ensure("test", C, cfg, test=False))
    assert not counter.ensure("test", C, cfg, test=False)
    assert counter.update("test", C, {"cpu_time": True}, test=False)
    for cmd in [
        call.args[0] for call in rac.call_args_list if call.args[0][1] == "update"
    ]:
        assert "--filter=test-person" in cmd and "--filter-type=" + kind in cmd


@pytest.mark.parametrize(
    "change",
    [
        {"filter_type": "all"},
        {"filter_type": "all-selected"},
        {"filter": "foo"},
        {"filter_type": "all-selected", "filter": ""},
        {"group": "data-separation"},
    ],
)
def test_no_accidental_filter_replacement(change, rac):
    rac.side_effect = [FILTERED, V]
    with pytest.raises(
        SettingsError
        if "group" in change or change.get("filter_type") == "all"
        else InvocationError
    ):
        counter.update("test", C, change, test=False)
    assert all(c.args[0][1] == "list" for c in rac.call_args_list)


@pytest.mark.parametrize("category", ["inet", "com", "module", "addin"])
def test_new_revoke_categories(rac, category):
    row = f"name : p\n{category} : list\n" + V
    data = "name : old\ndescr : private\n\n" + V
    rac.side_effect = [
        row,
        data,
        row,
        data,
        "",
        row.replace("aa", "bb"),
        V.replace("aa", "bb"),
    ]
    assert profile.acl("p", C, category)["entries"] == ["old"]
    assert (
        profile.revoke("p", C, category, "old", "old", "aa", test=False)["revoked"]
        == "old"
    )


HASH = base64.b64encode(bytes(range(32))).decode()


@pytest.mark.parametrize("category", ["module", "addin"])
def test_grant_exact_hash_no_leak(rac, category):
    row = f"name : p\n{category} : list\n" + V
    after = row.replace("aa", "bb")
    entries = "name : tool\ndescr :\nhash : " + HASH + "\n\ndata-version : bb"
    rac.side_effect = [
        row,
        V,
        row,
        V,
        CommandError("timeout"),
        after,
        entries,
        after,
        entries,
    ]
    args = ("p", C, category, "tool", HASH, "tool", "aa")
    assert profile.ensure_hash(*args) and rac.call_count == 2
    result = profile.ensure_hash(*args, test=False)
    assert HASH not in str(result) and result["reconciled_after_error"]
    assert not profile.ensure_hash(*args, test=False)
    (cmd,) = [c.args[0] for c in rac.call_args_list if "update" in c.args[0]]
    assert cmd[:6] == ["profile", "acl", "--name=p", category, "update", "--name=tool"]
    assert "--hash=" + HASH in cmd and "--data-version=aa" in cmd


@pytest.mark.parametrize(
    "cat,digest,confirm,version",
    [
        ("app", HASH, "tool", "aa"),
        ("module", "bad", "tool", "aa"),
        ("addin", HASH, "other", "aa"),
        ("module", HASH, "tool", None),
        ("addin", HASH, "tool", "bb"),
    ],
)
def test_fail_closed_hash(rac, cat, digest, confirm, version):
    rac.side_effect = ["name : p\naddin : list\n" + V, V]
    with pytest.raises(SettingsError if version == "bb" else InvocationError):
        profile.ensure_hash("p", C, cat, "tool", digest, confirm, version, test=False)
    assert all("update" not in c.args[0] for c in rac.call_args_list)


def test_hash_drift_requires_revoke_first(rac):
    rac.side_effect = [
        "name : p\nmodule : list\n" + V,
        "name : tool\nhash : old\n\n" + V,
    ]
    with pytest.raises(SettingsError):
        profile.ensure_hash("p", C, "module", "tool", HASH, "tool", "aa", test=False)
    assert rac.call_count == 2
