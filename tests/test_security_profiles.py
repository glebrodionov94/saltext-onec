from unittest.mock import Mock

import pytest

from saltext.onec.modules import onec_profile as api
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

C = "12345678-1234-1234-1234-123456789abc"
DENY = "name : deny\ndescr : private\nconfig : no\npriv : no\ndirectory : list\ncom : list\naddin : list\nmodule : list\napp : list\ninet : list\ncrypto : no\nright-extension : no\nright-extension-definition-roles :\nall-modules-extension : no\nmodules-available-for-extension :\nmodules-not-available-for-extension :\nprivileged-mode-roles :\ndata-version : aa\ntechnological-settings-change : no"
EMPTY = "data-version : aa"


@pytest.fixture
def rac(monkeypatch, private_minion):
    client = Mock()
    client.auth.return_value = []
    monkeypatch.setattr(api, "_Client", lambda *args: client)
    return client.run


def test_create_empty_profile_and_repeat(rac):
    rac.side_effect = ["", "", "", EMPTY, DENY, *([EMPTY] * 6), DENY, *([EMPTY] * 6)]
    assert api.ensure("deny", C) == {"created": "deny"}
    assert api.ensure("deny", C, test=False) == {"created": "deny"}
    assert not api.ensure("deny", C, test=False)
    writes = [c.args[0] for c in rac.call_args_list if "update" in c.args[0]]
    assert len(writes) == 1 and "--name=deny" in writes[0]


@pytest.mark.parametrize(
    "bad",
    [
        DENY.replace("priv : no", "priv : yes"),
        DENY.replace("app : list", "app : all"),
        DENY.replace("name : deny", "name : DENY"),
        DENY.replace("privileged-mode-roles :", "privileged-mode-roles : admin"),
        DENY + "\nfuture-access : yes",
    ],
)
def test_refuse_existing_permissions(rac, bad):
    rac.return_value = bad
    with pytest.raises(SettingsError):
        api.ensure("deny", C, test=False)
    assert rac.call_count == 1


APP = "name : dummy\nwild : private\n\n" + EMPTY
DIR = (
    "alias : /docs\nphysicalPath : private\nallowedRead : yes\nallowedWrite : no\n\n"
    + EMPTY
)


@pytest.mark.parametrize(
    "category,entry,key,text",
    [("app", "dummy", "name", APP), ("directory", "/docs", "alias", DIR)],
)
def test_revoke_exact_entry_without_exposing_values(rac, category, entry, key, text):
    rac.side_effect = [
        DENY,
        DENY,
        text,
        DENY,
        text,
        *([EMPTY] * 5),
        CommandError("timeout"),
        DENY.replace("aa", "bb"),
        EMPTY.replace("aa", "bb"),
        *([EMPTY.replace("aa", "bb")] * 5),
        DENY,
        EMPTY,
    ]
    info = api.info("deny", C)
    assert info["data_version"] == "aa" and "private" not in str(info)
    snapshot = api.acl("deny", C, category)
    assert snapshot["entries"] == [entry] and "private" not in str(snapshot)
    assert api.revoke("deny", C, category, entry, entry, "aa", test=False)[
        "reconciled_after_error"
    ]
    assert not api.revoke("deny", C, category, entry, entry, "aa", test=False)
    writes = [c.args[0] for c in rac.call_args_list if "remove" in c.args[0]]
    assert len(writes) == 1 and writes[0][:5] == [
        "profile",
        "acl",
        "--name=deny",
        category,
        "remove",
    ]
    assert "--" + key + "=" + entry in writes[0] and "--data-version=aa" in writes[0]


@pytest.mark.parametrize(
    "ver,confirm,data",
    [
        ("bb", "dummy", APP),
        (None, "dummy", APP),
        ("aa", "wrong", APP),
        ("aa", "dummy", APP.replace("aa", "bb")),
        ("aa", "dummy", APP.replace("dummy", "Dummy")),
        ("aa", "dummy", APP.split("data-version")[0]),
    ],
)
def test_unsafe_revoke_refused(rac, ver, confirm, data):
    rac.side_effect = [DENY, data]
    with pytest.raises(
        InvocationError if not ver or confirm != "dummy" else SettingsError
    ):
        api.revoke("deny", C, "app", "dummy", confirm, ver, test=False)
    assert not any("remove" in c.args[0] for c in rac.call_args_list)


def test_revoke_checks_peers(rac):
    rac.side_effect = [
        DENY,
        "name : peer\n\n" + APP,
        *([EMPTY] * 5),
        "",
        DENY.replace("aa", "bb"),
        EMPTY.replace("aa", "bb"),
        *([EMPTY.replace("aa", "bb")] * 5),
    ]
    with pytest.raises(CommandError):
        api.revoke("deny", C, "app", "dummy", "dummy", "aa", test=False)


def test_remove_and_repeat(rac):
    rac.side_effect = [DENY, *([EMPTY] * 6), "", DENY, "", "", ""]
    assert api.remove("deny", C, "deny", "aa", test=False) == {"removed": "deny"}
    assert api.remove("deny", C, "deny", "aa", test=False) == {}
    writes = [c.args[0] for c in rac.call_args_list if "remove" in c.args[0]]
    assert (
        len(writes) == 1
        and "--name=deny" in writes[0]
        and "--data-version=aa" not in writes[0]
    )


@pytest.mark.parametrize(
    "replies",
    [
        [DENY, DIR],
        [DENY, *([EMPTY] * 6), "infobase : " + C + "\nname : ib"],
        [DENY, *([EMPTY] * 6), "", DENY.replace("aa", "ab")],
    ],
)
def test_remove_requires_empty_unchanged_cluster(rac, replies):
    rac.side_effect = replies
    with pytest.raises(SettingsError):
        api.remove("deny", C, "deny", "aa", test=False)
    assert not any("remove" in c.args[0] for c in rac.call_args_list)
