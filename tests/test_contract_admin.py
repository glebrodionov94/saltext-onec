"""Offline administrator contract on versioned RAC responses."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import admin, admin_queries
from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_admin
from saltext.onec.utils.errors import CommandError, InvocationError, SettingsError

C = "abcdef01-1234-4321-8123-123456789abc"
V = "data-version : 01"
BOSS = "name : boss\nauth : pwd\nread-only : no\n\n"
OTHER = "name : other\nauth : pwd\nread-only : no\n\n"


@pytest.mark.parametrize("cluster", [None, C])
@pytest.mark.parametrize("observed", ["02", "03"])
def test_bootstrap_version_ack_matches_independent_read(cluster, observed):
    client = rac(V, "data-version : 02\n\n", BOSS + "data-version : " + observed)

    def apply():
        return admin.admin_present(
            client, "boss", "boss", cluster, bootstrap=True, test=False
        )

    if observed == "02":
        assert apply()["added"] == "boss"
    else:
        with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED"):
            apply()
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "register",
        "list",
    ]


def rac(*answers):
    creds = {name: {"user": name, "password": "PRIVATE"} for name in ("boss", "other")}
    client = RacClient({}, {"onec": {"credentials": creds}})
    client.run = Mock(side_effect=answers)
    return client


@pytest.mark.parametrize("requested,returned", [(C.upper(), C), (C, C.upper())])
def test_scope_canonical_on_both_sides(monkeypatch, requested, returned):
    client = rac(f"cluster : {returned}\n" + BOSS + V)
    monkeypatch.setattr(onec_admin, "_client", lambda profile: client)
    assert onec_admin.info("boss", "cluster", requested) == {
        "name": "boss",
        "auth": "pwd",
        "read_only": "no",
    }
    assert "--cluster=" + C in client.run.call_args.args[0]


@pytest.mark.parametrize("returned", ["PRIVATE", C[:-1] + "d"])
def test_wrong_provider_identity_is_not_absence(returned):
    client = rac(f"cluster : {returned}\n" + BOSS + V)
    with pytest.raises(SettingsError) as err:
        admin_queries.exists(client, "boss", C)
    assert "PRIVATE" not in str(err.value)


@pytest.mark.parametrize("cluster", [None, C])
@pytest.mark.parametrize(
    "reply",
    [
        CommandError("RAC_TIMEOUT: PRIVATE"),
        "PRIVATE",
        None,
        "data-version : 01",
        "data-version : 02\nPRIVATE",
        "data-version : zz",
    ],
)
def test_uncertain_bootstrap_stops_without_sending_new_login(cluster, reply):
    client = rac(V, reply, BOSS + V)
    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED") as err:
        admin.admin_present(client, "boss", "boss", cluster, bootstrap=True, test=False)
    assert "PRIVATE" not in str(err.value)
    assert [c.args[0][2] for c in client.run.call_args_list] == ["list", "register"]


@pytest.mark.parametrize("test", [True, False])
@pytest.mark.parametrize(
    "writer",
    [
        "name : boss\nread-only : no\n\n",
        "name : boss\nauth : pwd\n\n",
        BOSS.replace("boss", "Boss"),
    ],
)
def test_removal_requires_exact_known_writer(test, writer):
    client = rac(writer + OTHER + V, "", writer + V)
    with pytest.raises(SettingsError, match="last writable"):
        admin.admin_absent(client, "other", auth="boss", test=test)
    assert client.run.call_count == 1


@pytest.mark.parametrize(
    "options",
    [
        {"name": ""},
        {"auth_methods": []},
        {"credential": {}},
        {"os_user": False, "credential": None},
        {"bootstrap": True, "auth": "bad:PRIVATE"},
        {"bootstrap": True, "read_only": True},
        {"bootstrap": 1},
        {"read_only": 0},
        {"cluster": C, "read_only": True},
        {"cluster": "PRIVATE"},
        {"credential": "other"},
    ],
)
def test_invalid_registration_before_io(options):
    client = rac(V)
    opts = {"name": "boss", "credential": "boss", **options}
    with pytest.raises(InvocationError) as err:
        admin.admin_present(client, **opts)
    assert "PRIVATE" not in str(err.value)
    client.run.assert_not_called()


@pytest.mark.parametrize(
    "operation,arguments",
    [
        (admin_queries.verify, {"auth": "boss", "cluster": "PRIVATE"}),
        (admin.admins, {"auth": "bad:PRIVATE"}),
        (admin.admin_absent, {"name": None}),
        (admin_queries.exists, {"name": False}),
    ],
)
def test_bad_selectors_before_io(operation, arguments):
    client = rac(V)
    with pytest.raises(InvocationError) as err:
        operation(client, **arguments)
    assert "PRIVATE" not in str(err.value)
    client.run.assert_not_called()


def test_unresolved_bootstrap_auth_before_anonymous_read():
    client = rac(V)
    with pytest.raises(SettingsError):
        admin.admin_present(client, "boss", "boss", auth="missing", bootstrap=True)
    client.run.assert_not_called()


@pytest.mark.parametrize("remove", [True, False])
@pytest.mark.parametrize(
    "error",
    [
        SettingsError("RAC_ACCESS_DENIED: PRIVATE"),
        CommandError("RAC_AUTH_AGENT: PRIVATE"),
    ],
)
def test_refusal_never_reconciles_or_leaks(remove, error):
    client = rac(BOSS + (OTHER if remove else "") + V, error)
    with pytest.raises(type(error), match="^" + str(error).partition(":")[0]) as err:
        if remove:
            admin.admin_absent(client, "other", auth="boss", test=False)
        else:
            admin.admin_present(client, "other", "other", auth="boss", test=False)
    assert "PRIVATE" not in str(err.value)
    assert client.run.call_count == 2


@pytest.mark.parametrize("test", [True, False])
def test_registration_must_not_infer_writer_password_method(test):
    writer = "name : boss\nread-only : no\n\n"
    client = rac(writer + V, "", writer + OTHER + V)
    with pytest.raises(SettingsError, match="writable administrator"):
        admin.admin_present(client, "other", "other", auth="boss", test=test)
    assert client.run.call_count == 1


@pytest.mark.parametrize("scope,cluster", [("agent", None), ("cluster", C)])
def test_explicit_no_is_not_an_omitted_role(scope, cluster):
    reader = OTHER.replace("read-only : no", "read-only : yes")
    client = rac(
        BOSS + reader + V,
        BOSS + reader + V,
        BOSS + V,
        "",
        BOSS + OTHER + V,
        BOSS + OTHER + V,
    )

    def ensure(**kwargs):
        return admin.admin_present(
            client, "other", "other", cluster, auth="boss", test=False, **kwargs
        )

    assert ensure() == {}
    with pytest.raises(SettingsError, match="incompatible"):
        ensure(read_only=False)
    assert ensure(read_only=False) == {"added": "other", "scope": scope}
    assert "--read-only=no" in client.run.call_args_list[3].args[0]
    assert ensure(read_only=False) == {}
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "list",
        "list",
        "register",
        "list",
        "list",
    ]


@pytest.mark.parametrize(
    "error",
    [
        CommandError("RAC_AUTH_CLUSTER: PRIVATE"),
        SettingsError("RAC_ACCESS_DENIED: PRIVATE"),
    ],
)
def test_wrong_scope_or_access_denial_does_not_send_login(error):
    client = rac(error)
    with pytest.raises(type(error), match="^" + str(error).partition(":")[0]) as err:
        admin.admin_present(client, "boss", "boss", bootstrap=True, test=False)
    assert "PRIVATE" not in str(err.value)
    assert client.run.call_count == 1
    assert client.run.call_args.args[0] == [
        "agent",
        "admin",
        "list",
        "--get-data-version",
    ]


@pytest.mark.parametrize(
    "reply",
    [CommandError("RAC_TIMEOUT: PRIVATE"), SettingsError("RAC_ACCESS_DENIED: PRIVATE")],
)
def test_state_bootstrap_has_no_unconfirmed_diff(monkeypatch, tmp_path, reply):
    from saltext.onec.states import onec_admin as state

    client = rac(V, reply, BOSS + V)
    opts = {"test": False, "cachedir": str(tmp_path)}
    monkeypatch.setattr(onec_admin, "_client", lambda profile: client)
    monkeypatch.setattr(onec_admin, "__opts__", opts)
    monkeypatch.setattr(state, "__opts__", opts)
    monkeypatch.setattr(state, "__salt__", {"onec_admin.ensure": onec_admin.ensure})
    result = state.present("boss", scope="agent", credential="boss", bootstrap=True)
    assert result["result"] is False and result["changes"] == {}
    assert "PRIVATE" not in str(result)
    assert client.run.call_count == 2


def test_readback_normalizes_survivor_uuid_without_exposing_credentials():
    def writer(cid):
        return f"cluster : {cid}\npwd : PRIVATE\n" + BOSS

    client = rac(
        writer(C.upper()) + OTHER + V,
        "",
        writer(C) + "data-version : 02",
        writer(C) + "data-version : 02",
    )
    assert admin.admin_absent(client, "other", C.upper(), "boss", False) == {
        "scope": "cluster",
        "removed": "other",
    }
    assert admin.admin_absent(client, "other", C, "boss", False) == {}
    assert [c.args[0][2] for c in client.run.call_args_list] == [
        "list",
        "remove",
        "list",
        "list",
    ]
