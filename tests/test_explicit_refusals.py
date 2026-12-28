"""Exercise state -> execution -> client with only the RAC boundary replaced."""

from importlib import import_module
from unittest.mock import Mock

import pytest

from saltext.onec.clients import admin
from saltext.onec.clients.policies import _METRICS
from saltext.onec.clients.profiles import _BASE, _CATEGORIES
from saltext.onec.clients.rac import RacClient
from saltext.onec.utils.transport import CommandError, _failure

C = "12345678-1234-4234-8234-123456789abc"
S = "32345678-1234-4234-8234-123456789abc"
V1 = "data-version : 01\n"
V2 = "data-version : 02\n"
AGENT = "host : lab\nport : 1640\nagent-user-auth-lock-duration : 60\n"
CLUSTER = f"cluster : {C}\nname : lab\nhost : node.invalid\nport : 1641\n"
PEER = f"cluster : {S}\nname : peer\nhost : peer.invalid\nport : 1741\n"
BOTH = PEER + "\n" + CLUSTER
SERVER = f"server : {S}\nusing : main\n"
PROCESS = (
    "process : 42345678-1234-4234-8234-123456789abc\n"
    f"server : {S}\nconnections : 0\nsessions : 0\n"
)
OTHER_METRICS = sorted(_METRICS - {"duration"})
COUNTER = (
    "name : usage\ncollection-time : 60\nfilter-type : all\nfilter :\n"
    "group : users\nduration : analyze\n"
    + "".join(f"{key} : not-analyze\n" for key in OTHER_METRICS)
    + "\n"
)
LIMIT = (
    "name : observation\ncounter : usage\naction : none\nduration : 120\n"
    + "".join(f"{key} : 0\n" for key in OTHER_METRICS)
    + "\n"
)
PROFILE = "name : sandbox\n" + "".join(f"{key} : {val}\n" for key, val in _BASE.items())
DIGEST = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
ACL = dict(entry="tool", confirm="tool", expected_data_version="01")
WRITER = "name : writer\nauth : pwd\nread-only : no\n\n"
NEW = "name : operator\nauth : pwd\nread-only : no\n\n"


def empty_acls(version, skip=None):
    return [
        (f"profile acl {category} list", version)
        for category in _CATEGORIES
        if category != skip
    ]


def case(state, name, before, write, after, **kwargs):
    if (
        state not in ("agent.managed", "cluster.present")
        and kwargs.get("scope") != "agent"
    ):
        kwargs["cluster"] = C
    return pytest.param(
        state,
        name,
        kwargs,
        before,
        write,
        after,
        id=state + ("-bootstrap-" + kwargs["scope"] if kwargs.get("bootstrap") else ""),
    )


# The post-write reads always show a matching change. They must be consumed
# only for an ambiguous outcome, never to claim another writer's work.
CASES = [
    case(
        "agent.managed",
        "lab",
        [("agent info", AGENT)] * 2,
        "agent update",
        [("agent info", AGENT.replace("60", "90"))],
        settings={"agent_user_auth_lock_duration": 90},
    ),
    case(
        "cluster.managed",
        "lab",
        [("cluster info", CLUSTER + "expiration-timeout : 10\n" + V1)],
        "cluster update",
        [("cluster info", CLUSTER + "expiration-timeout : 120\n" + V2)],
        settings={"expiration_timeout": 120},
    ),
    case(
        "server.managed",
        "lab",
        [("server info", SERVER + "connections-limit : 12\n" + V1)],
        "server update",
        [("server info", SERVER + "connections-limit : 256\n" + V2)],
        server=S,
        settings={"connections_limit": 256},
    ),
    case(
        "cluster.present",
        "lab",
        [("cluster list", "")],
        "cluster insert",
        [("cluster list", CLUSTER)],
        host="node.invalid",
        port=1641,
    ),
    case(
        "cluster.absent",
        "lab",
        [
            ("cluster list", BOTH),
            ("infobase summary list", ""),
            ("server list", SERVER),
            ("process list", PROCESS),
            ("process list", PROCESS),
            ("connection list", ""),
            ("session list", ""),
            ("connection list", ""),
            ("session list", ""),
            ("process list", PROCESS),
            ("process list", PROCESS),
            ("server list", SERVER),
            ("cluster list", BOTH),
        ],
        "cluster remove",
        [("cluster list", PEER)],
        confirm=C,
    ),
    case(
        "counter.managed",
        "usage",
        [
            (
                "counter list",
                COUNTER.replace("duration : analyze", "duration : not-analyze") + V1,
            ),
            ("limit list", V1),
        ],
        "counter update",
        [("counter list", COUNTER + V2)],
        settings={"duration": True},
    ),
    case(
        "counter.present",
        "usage",
        [("counter list", V1)],
        "counter update",
        [("counter list", COUNTER + V2)],
        settings={
            "collection_time": 60,
            "group": "users",
            "filter_type": "all",
            "duration": True,
        },
    ),
    case(
        "counter.absent",
        "usage",
        [("counter list", COUNTER + V1), ("limit list", V1)],
        "counter remove",
        [("counter list", V2)],
        confirm="usage",
    ),
    case(
        "limit.managed",
        "observation",
        [
            ("limit list", LIMIT.replace("120", "10") + V1),
            ("counter list", COUNTER + V1),
        ],
        "limit update",
        [("limit list", LIMIT + V2)],
        settings={"duration": 120},
    ),
    case(
        "limit.present",
        "observation",
        [("limit list", V1), ("counter list", COUNTER + V1)],
        "limit update",
        [("limit list", LIMIT + V2)],
        settings={"counter": "usage", "action": "none", "duration": 120},
    ),
    case(
        "limit.absent",
        "observation",
        [("limit list", LIMIT + V1)],
        "limit remove",
        [("limit list", V2)],
        confirm="observation",
    ),
    case(
        "profile.managed",
        "sandbox",
        [
            ("profile list", PROFILE.replace("priv : no", "priv : yes") + V1),
            *empty_acls(V1),
        ],
        "profile update",
        [("profile list", PROFILE + V2), *empty_acls(V2)],
        settings={"priv": False},
    ),
    case(
        "profile.present",
        "sandbox",
        [("profile list", "")] * 2,
        "profile update",
        [("profile list", PROFILE + V1), *empty_acls(V1)],
    ),
    case(
        "profile.absent",
        "sandbox",
        [
            ("profile list", PROFILE + V1),
            *empty_acls(V1),
            ("infobase summary list", ""),
            ("profile list", PROFILE + V1),
        ],
        "profile remove",
        [("profile list", "")],
        confirm="sandbox",
        expected_data_version="01",
    ),
    case(
        "profile.acl_present",
        "sandbox",
        [
            ("profile list", PROFILE + V1),
            ("profile acl module list", V1),
            *empty_acls(V1, "module"),
        ],
        "profile acl module update",
        [
            ("profile list", PROFILE + V2),
            ("profile acl module list", f"name : tool\nhash : {DIGEST}\n\n" + V2),
            *empty_acls(V2, "module"),
        ],
        category="module",
        digest=DIGEST,
        **ACL,
    ),
    case(
        "profile.acl_absent",
        "sandbox",
        [
            ("profile list", PROFILE + V1),
            ("profile acl app list", "name : tool\n\n" + V1),
            *empty_acls(V1, "app"),
        ],
        "profile acl app remove",
        [
            ("profile list", PROFILE + V2),
            ("profile acl app list", V2),
            *empty_acls(V2, "app"),
        ],
        category="app",
        **ACL,
    ),
    case(
        "admin.present",
        "operator",
        [("cluster admin list", WRITER + V1)],
        "cluster admin register",
        [("cluster admin list", WRITER + NEW + V2)],
        scope="cluster",
        auth="writer",
        credential="operator",
    ),
    case(
        "admin.absent",
        "operator",
        [("cluster admin list", WRITER + NEW + V1)],
        "cluster admin remove",
        [("cluster admin list", WRITER + V2)],
        scope="cluster",
        auth="writer",
    ),
]
for scope in ("agent", "cluster"):
    listing = f"{scope} admin list"
    CASES.append(
        case(
            "admin.present",
            "operator",
            [(listing, V1)],
            f"{scope} admin register",
            [(listing, NEW + V2)],
            scope=scope,
            bootstrap=True,
            credential="operator",
        )
    )


@pytest.fixture
def pillar():
    credentials = {
        user: {"user": user, "password": user + "-fixture"}
        for user in ("writer", "operator")
    }
    return {"onec": {"credentials": credentials}}


def operation(args):
    # Include nested verbs: a repeated ACL/admin mutation is not a read.
    return " ".join(arg for arg in args if not arg.startswith("--"))


@pytest.mark.parametrize("state,name,kwargs,before,write,after", CASES)
@pytest.mark.parametrize(
    "reason",
    [
        "authentication failed",
        "already exists",
        "corp license",
        "unknown option",
        "not found",
        "access denied",
        "unknown option: --get-data-version",
        "agent administrator is not authenticated",
        "cluster administrator is not authenticated",
        "timeout",
    ],
)
def test_write_outcome(
    monkeypatch,
    private_minion,
    pillar,
    state,
    name,
    kwargs,
    before,
    write,
    after,
    reason,
):
    resource, action = state.split(".")
    mod = import_module("saltext.onec.modules.onec_" + resource)
    adapter = import_module("saltext.onec.states.onec_" + resource)
    fn = {
        "managed": "update",
        "present": "ensure",
        "absent": "remove",
        "acl_present": "ensure_hash",
        "acl_absent": "revoke",
    }[action]
    monkeypatch.setattr(
        adapter, "__salt__", {f"onec_{resource}.{fn}": getattr(mod, fn)}
    )
    monkeypatch.setitem(adapter.__opts__, "test", False)
    monkeypatch.setattr(mod, "__pillar__", pillar)
    timeout = reason == "timeout"
    error = CommandError("RAC_TIMEOUT") if timeout else _failure("rac", reason)
    script = [*before, (write, error), *after]
    run = Mock(side_effect=[reply for _, reply in script])
    monkeypatch.setattr(RacClient, "run", run)

    result = getattr(adapter, action)(name, **kwargs)

    calls = [call.args[0] for call in run.call_args_list]
    bootstrap = kwargs.get("bootstrap", False)
    expected = script if timeout and not bootstrap else script[: len(before) + 1]
    assert [operation(args) for args in calls] == [cmd for cmd, _ in expected], result
    if state == "cluster.absent":
        processes = [args for args in calls if operation(args) == "process list"]
        assert [
            [a for a in args if a.startswith("--server=")] for args in processes
        ] == [[], [f"--server={S}"], [], [f"--server={S}"]]
    if resource == "admin":
        scope = kwargs["scope"]
        for args in calls:
            if args[2] == "list":
                assert "--get-data-version" in args
            if args[2] == "register":
                assert "--pwd=operator-fixture" in args
            if bootstrap:
                assert not any(arg.startswith(f"--{scope}-") for arg in args)
            else:
                assert f"--{scope}-user=writer" in args
                assert f"--{scope}-pwd=writer-fixture" in args
        assert "-fixture" not in str(result)
    if timeout and bootstrap:
        assert result["result"] is False and result["changes"] == {}, result
        assert result["comment"].startswith("ADMIN_UNCONFIRMED:")
    elif timeout:
        assert result["result"] is True and result["changes"], result
        if write not in ("agent update", "cluster update", "server update"):
            assert result["changes"]["reconciled_after_error"] is True
    else:
        assert result["result"] is False and result["changes"] == {}, result
        assert str(error).partition(":")[0] in result["comment"]


@pytest.mark.parametrize("remove", [False, True])
@pytest.mark.parametrize("readback", ["authentication failed", "already exists"])
def test_admin_timeout_then_refused_read_is_unconfirmed(
    monkeypatch, pillar, remove, readback
):
    """An explicit refusal *to read* cannot settle the preceding ambiguous write."""
    client = RacClient({}, pillar)
    before = WRITER + NEW + V1 if remove else WRITER + V1
    run = Mock(
        side_effect=[before, CommandError("RAC_TIMEOUT"), _failure("rac", readback)]
    )
    monkeypatch.setattr(client, "run", run)
    with pytest.raises(CommandError, match="^ADMIN_UNCONFIRMED:"):
        if remove:
            admin.admin_absent(client, "operator", auth="writer", test=False)
        else:
            admin.admin_present(
                client, "operator", "operator", auth="writer", test=False
            )
    calls = [call.args[0] for call in run.call_args_list]
    assert [operation(args) for args in calls] == [
        "agent admin list",
        "agent admin remove" if remove else "agent admin register",
        "agent admin list",
    ]
    assert "--agent-user=writer" in calls[-1]
    assert "--agent-pwd=writer-fixture" in calls[-1]


@pytest.mark.parametrize("scope", ["agent", "cluster"])
def test_confirmed_bootstrap_checks_new_credentials(monkeypatch, pillar, scope):
    client = RacClient({}, pillar)
    run = Mock(side_effect=[V1, "", NEW + V2])
    monkeypatch.setattr(client, "run", run)
    changes = admin.admin_present(
        client,
        "operator",
        "operator",
        cluster=C if scope == "cluster" else None,
        bootstrap=True,
        test=False,
    )
    assert changes == {"added": "operator", "scope": scope}
    calls = [call.args[0] for call in run.call_args_list]
    assert [operation(args) for args in calls] == [
        f"{scope} admin list",
        f"{scope} admin register",
        f"{scope} admin list",
    ]
    assert f"--{scope}-user=operator" in calls[-1]
    assert f"--{scope}-pwd=operator-fixture" in calls[-1]
