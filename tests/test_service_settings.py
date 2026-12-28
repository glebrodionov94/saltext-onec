from unittest.mock import Mock

import pytest

from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError, VersionConflict

C = "12345678-1234-1234-1234-123456789abc"
S = "22345678-1234-1234-1234-123456789abc"
ID = "32345678-1234-1234-1234-123456789abc"
V = "data-version : aa"
ROW = f"setting : {ID}\nservice : 18\ninfobase-name : ERP\nactive : no\n"
SIZE = "max-service-data-size : 123\nservice-data-dir : private\n"
LOW = ROW + SIZE + "service-data-access-speed : low\n\n"
HIGH = LOW.replace("low", "high")
ACK = f"setting : {ID}\ndata-version : bb"
DAYS = "number-of-days-before-data-transfer"
K = dict(cluster=C, scope="server", server=S, service=18, infobase_name="ERP")
LOWER = {"service_data_access_speed": "low"}


@pytest.fixture
def api(private_minion, monkeypatch):
    from saltext.onec.modules import onec_service_setting as api

    client = Mock()
    client.auth.return_value = []
    monkeypatch.setattr(api, "_Client", lambda *args: client)
    return api, client.run


def test_contract():
    from importlib.util import find_spec

    from saltext.onec import modules

    assert find_spec(modules.__name__ + ".onec_service_setting")


def writes(run):
    return [c.args[0] for c in run.call_args_list if c.args[0][1] != "list"]


def test_create_then_noop(api):
    m, rac = api
    rac.side_effect = [V, V, ACK, LOW + "data-version : bb", LOW + V, LOW + V]
    assert m.ensure(**K, settings=LOWER)
    assert not writes(rac)
    assert m.ensure(**K, settings=LOWER, test=False)["created"] == ID
    assert not m.ensure(**K, settings=LOWER, test=False)
    data = m.snapshot("server", C, server=S)
    assert (
        "private" not in str(data)
        and data["data_version"] == "aa"
        and data["settings"][0]["setting"] == ID
    )
    (cmd,) = writes(rac)
    assert cmd[:2] == ["service-setting-server", "insert"]
    assert {
        "--server=" + S,
        "--cluster=" + C,
        "--service=18",
        "--infobase-name=ERP",
        "--data-version=aa",
        "--service-data-access-speed=low",
    } <= set(cmd)


@pytest.mark.parametrize(
    "bad",
    [
        {"server": None},
        {"scope": "cluster"},
        {"scope": False},
        {"infobase_name": ""},
        {"service": 18.0},
        {"service": 1},
        {"test": "False"},
        {"settings": {}},
        {"settings": {"active": True}},
        {"settings": {"max_service_data_size": True}},
        {"settings": {"service_data_access_speed": "fast"}},
        {"settings": {"service_data_dir": "private"}},
        {"settings": {DAYS: 3}},
        {"settings": {**LOWER, "service-data-access-speed": "low"}},
    ],
)
def test_invalid_before_rac(api, bad):
    m, rac = api
    with pytest.raises(InvocationError):
        m.ensure(**{**K, "settings": LOWER, **bad})
    rac.assert_not_called()


@pytest.mark.parametrize("func", ["ensure", "update"])
def test_guard_and_verify_update(api, func):
    m, rac = api
    call = getattr(m, func)
    rac.side_effect = [
        HIGH + V,
        HIGH + V,
        CommandError("RAC_TIMEOUT: verify state"),
        LOW + V,
        LOW + V,
    ]
    with pytest.raises(SettingsError, match="CONFLICT"):
        call(**K, settings=LOWER, expected_data_version="ab", test=False)
    assert call(**K, settings=LOWER, test=False)["reconciled_after_error"]
    assert call(**K, settings=LOWER, test=False, expected_data_version="ab") == {}
    (cmd,) = writes(rac)
    assert (
        cmd[1] == "update" and "--setting=" + ID in cmd and "--data-version=aa" in cmd
    )
    assert not any("max-service-data-size" in x for x in cmd)


def test_cluster_partial_update(api):
    m, rac = api
    before = ROW + DAYS + " : 7\n\n" + V
    rac.side_effect = [before, "", before.replace(" : 7", " : 12")]
    assert m.update("cluster", C, 18, "ERP", {DAYS: 12}, test=False)["updated"] == ID
    (cmd,) = writes(rac)
    assert cmd[0] == "service-setting-cluster" and not any(
        "--server=" in x for x in cmd
    )


@pytest.mark.parametrize(
    "data",
    [
        V,
        HIGH.replace("ERP", "erp") + V,
        HIGH.replace("active : no", "active : yes") + V,
        HIGH + LOW.replace(ID, C) + V,
        HIGH,
        HIGH.replace("service : 18", "service : 018") + V,
    ],
)
def test_manage_never_creates_or_overwrites_active(api, data):
    m, rac = api
    rac.return_value = data
    with pytest.raises(SettingsError):
        m.update(**K, settings=LOWER, test=False)
    assert not writes(rac)


@pytest.mark.parametrize(
    "changed",
    [
        LOW.replace("123", "124"),
        LOW.replace(ID, S),
        HIGH,
        LOW + LOW.replace(ID, S).replace("ERP", "other"),
    ],
)
def test_detect_other_changes(api, changed):
    m, rac = api
    rac.side_effect = [HIGH + V, "", changed + V]
    with pytest.raises(CommandError):
        m.ensure(**K, settings=LOWER, test=False)
    assert len(writes(rac)) == 1


def test_native_stale_conflict_is_not_success(api):
    m, rac = api
    rac.side_effect = [V, VersionConflict("conflict"), LOW + V]
    with pytest.raises(VersionConflict):
        m.ensure(**K, settings=LOWER, test=False)
    assert len(writes(rac)) == 1


def test_wrong_ack_uuid(api):
    m, rac = api
    rac.side_effect = [V, ACK.replace(ID, C), LOW + V]
    with pytest.raises(CommandError):
        m.ensure(**K, settings=LOWER, test=False)


def test_remove_and_repeat(api):
    m, rac = api
    rac.side_effect = [LOW + V, LOW + V, "", V, V]
    assert m.remove(**K, confirm=ID, expected_data_version="aa")
    assert not writes(rac)
    assert (
        m.remove(**K, confirm=ID, expected_data_version="aa", test=False)["removed"]
        == ID
    )
    assert not m.remove(**K, confirm=ID, expected_data_version="aa", test=False)
    (cmd,) = writes(rac)
    assert (
        cmd[1] == "remove" and "--setting=" + ID in cmd and "--data-version=aa" in cmd
    )


@pytest.mark.parametrize(
    "data,confirm,v",
    [
        (LOW, C, "aa"),
        (LOW, ID, None),
        (LOW, ID, "bb"),
        (LOW.replace("ERP", "other"), ID, "aa"),
        (LOW.replace("active : no", "active : yes"), ID, "aa"),
    ],
)
def test_remove_guard(api, data, confirm, v):
    m, rac = api
    rac.return_value = data + V
    with pytest.raises(InvocationError if v is None else SettingsError):
        m.remove(**K, confirm=confirm, expected_data_version=v, test=False)
    assert not writes(rac)


CLUSTER = (
    ROW
    + "scalability : no\nservice-data-write-servers-priority : first-with-high-speed-data-access\nnumber-of-days-before-data-transfer : 7\nnumber-of-days-for-request-statistics-accumulation : 100\nnumber-of-requests-to-change-access-speed : 2\n\n"
)
ACTIVE = CLUSTER.replace("active : no", "active : yes")


def test_activate_exact_cluster_snapshot_only(api):
    m, rac = api
    rac.side_effect = [
        CLUSTER + V,
        CLUSTER + V,
        CommandError("RAC_TIMEOUT: verify state"),
        ACTIVE + V,
        ACTIVE + V,
    ]
    assert m.activate_cluster(C, [ID], "aa") == {"activated": [ID]}
    assert not writes(rac)
    assert m.activate_cluster(C, [ID], "aa", test=False)["reconciled_after_error"]
    assert not m.activate_cluster(C, [ID], "aa", test=False)
    (cmd,) = writes(rac)
    assert cmd == [
        "service-setting-cluster",
        "apply",
        "--cluster=" + C,
        "--data-version=aa",
    ]


@pytest.mark.parametrize(
    "before,ids,version",
    [
        (CLUSTER, [], "aa"),
        (CLUSTER, [ID, ID], "aa"),
        (CLUSTER, [C], "aa"),
        (CLUSTER, [ID], None),
        (CLUSTER, [ID], "bb"),
        (CLUSTER.replace("18", "19"), [ID], "aa"),
        (CLUSTER.replace("ERP", ""), [ID], "aa"),
        (CLUSTER + CLUSTER.replace(ID, C).replace("ERP", "other"), [ID], "aa"),
        (ROW + "\n", [ID], "aa"),
        (CLUSTER.replace("scalability : no", "scalability : yes"), [ID], "aa"),
    ],
)
def test_block_unreviewed_scope(api, before, ids, version):
    m, rac = api
    rac.return_value = before + V
    with pytest.raises(
        InvocationError
        if not ids or len(ids) != len(set(ids)) or version is None
        else SettingsError
    ):
        m.activate_cluster(C, ids, version, test=False)
    assert not writes(rac)


@pytest.mark.parametrize("after", [CLUSTER, ACTIVE.replace(" : 7", " : 8"), ""])
def test_fail_if_not_exactly_active(api, after):
    m, rac = api
    rac.side_effect = [CLUSTER + V, "", after + V]
    with pytest.raises(CommandError, match="UNCONFIRMED"):
        m.activate_cluster(C, [ID], "aa", test=False)
    assert len(writes(rac)) == 1


@pytest.mark.parametrize(
    "field,value", [("cluster", S), ("server", C), ("server", "invalid")]
)
@pytest.mark.parametrize("operation", ["list", "snapshot", "update"])
def test_server_scope_conflict_is_never_projected_or_written(
    api, field, value, operation
):
    from saltext.onec.clients.inventory import inventory

    m, rac = api
    row = HIGH.replace("service :", f"{field} : {value}\nservice :")
    rac.return_value = row if operation == "list" else row + V
    client = m._Client({}, {}, None)
    with pytest.raises(SettingsError) as error:
        if operation == "list":
            inventory(client, "service-setting-server", C, S, None)
        elif operation == "snapshot":
            m.snapshot("server", C, S)
        else:
            m.update(**K, settings=LOWER, test=False)
    assert value not in str(error.value)
    assert rac.call_count == 1 and not writes(rac)


def test_scope_bound_inventory_keeps_uuid_and_filters_extra_metadata(api):
    m, rac = api
    rac.return_value = (
        HIGH.replace("service :", f"cluster : {C}\nserver : {S.upper()}\nservice :") + V
    )
    (item,) = m.snapshot("server", C, S)["settings"]
    assert item["setting"] == ID and not {"server", "cluster"}.intersection(item)


def test_server_row_cannot_confirm_cluster_scope(api):
    m, rac = api
    rac.return_value = CLUSTER.replace("service :", f"server : {S}\nservice :") + V
    with pytest.raises(SettingsError, match="SERVICE_SCOPE"):
        m.snapshot("cluster", C)


@pytest.mark.parametrize(
    "code",
    ["RAC_CONFLICT", "RAC_AUTH_CLUSTER", "RAC_LICENSE_REQUIRED", "RAC_UNSUPPORTED"],
)
@pytest.mark.parametrize("action", ["insert", "update", "remove", "apply"])
def test_rejected_operation_cannot_claim_concurrent_success(api, code, action):
    m, rac = api
    before, after = {
        "insert": (V, LOW + V),
        "update": (HIGH + V, LOW + V),
        "remove": (LOW + V, V),
        "apply": (CLUSTER + V, ACTIVE + V),
    }[action]
    rac.side_effect = [before, CommandError(code + ": test marker"), after]
    with pytest.raises(CommandError, match=code) as exc:
        if action == "apply":
            m.activate_cluster(C, [ID], "aa", test=False)
        elif action == "remove":
            m.remove(**K, confirm=ID, expected_data_version="aa", test=False)
        else:
            m.ensure(**K, settings=LOWER, test=False)
    assert "test marker" not in str(exc.value)
    assert len(writes(rac)) == 1 and rac.call_count == 2


@pytest.mark.parametrize(
    "code", ["RAC_DECODE", "RAC_STDERR", "RAC_OUTPUT_LIMIT", "UNKNOWN"]
)
def test_insert_cannot_ignore_an_unreadable_identity(api, code):
    m, rac = api
    rac.side_effect = [V, CommandError(code + ": do not disclose"), LOW + V]
    with pytest.raises(CommandError, match="SERVICE_UNCONFIRMED") as exc:
        m.ensure(**K, settings=LOWER, test=False)
    assert "do not disclose" not in str(exc.value)
    assert rac.call_count == 2 and len(writes(rac)) == 1


def test_server_settings_cannot_be_activated_by_cluster_api(api):
    m, rac = api
    server = m._api("server", C, S, None, None)
    with pytest.raises(InvocationError, match="SERVICE_CONFIRM"):
        server.activate_cluster([ID], "aa", False)
    rac.assert_not_called()


@pytest.mark.parametrize("action", ["present", "managed"])
def test_server_new_version_is_not_activation_or_a_retry(api, monkeypatch, action):
    """Two pending settings after a native apply: stored options match, neither is active."""
    from saltext.onec.states import onec_service_setting as state

    module, rac = api
    peer = LOW.replace(ID, "42345678-1234-1234-1234-123456789abc").replace(
        "ERP", "Peer"
    )
    pending = LOW + peer
    rac.return_value = pending + V
    before = module.snapshot("server", C, server=S)
    # Native server apply returned zero, changed only the trailer and left both inactive.
    rac.return_value = pending + "data-version : bb"
    after = module.snapshot("server", C, server=S)
    assert (before["data_version"], after["data_version"]) == ("aa", "bb")
    assert after["settings"] == before["settings"]
    assert {row["infobase_name"]: row["active"] for row in after["settings"]} == {
        "ERP": "no",
        "Peer": "no",
    }
    monkeypatch.setattr(
        state,
        "__salt__",
        {
            "onec_service_setting.ensure": module.ensure,
            "onec_service_setting.update": module.update,
        },
    )
    for preview in (True, False, False):
        monkeypatch.setattr(state, "__opts__", dict(module.__opts__, test=preview))
        result = getattr(state, action)(name="stored", **K, settings=LOWER)
        assert result["result"] is True and result["changes"] == {}
    assert module.snapshot("server", C, server=S) == after
    assert rac.call_count == 6
    for request in rac.call_args_list:
        assert request.args[0] == [
            "service-setting-server",
            "list",
            "--cluster=" + C,
            "--server=" + S,
            "--get-data-version",
        ]


@pytest.mark.parametrize(
    "bad",
    [
        {"expected_data_version": False},
        {"expected_data_version": "xyz"},
        {"server": "bad"},
        {"settings": {"max_service_data_size": True}},
        {"service": "18"},
        {"infobase_name": ""},
    ],
)
def test_invalid_before_credentials(api, bad):
    module, rac = api
    client = module._Client({}, {}, None)
    rac.side_effect = AssertionError("unexpected I/O")
    with pytest.raises(InvocationError):
        module.ensure(**{**K, "settings": LOWER, **bad})
    client.auth.assert_not_called()
    rac.assert_not_called()


@pytest.mark.parametrize("action", ["insert", "update", "remove", "apply"])
@pytest.mark.parametrize(
    "failure", ["ack", "version", "permission", "parse", "transport"]
)
def test_service_unconfirmed_once(api, action, failure):
    m, rac = api
    before, after = {
        "insert": (V, LOW + V),
        "update": (HIGH + V, LOW + V),
        "remove": (LOW + V, V),
        "apply": (CLUSTER + V, ACTIVE + V),
    }[action]
    ack = ACK.replace("bb", "aa") if action == "insert" else ""
    if failure == "ack":
        ack = "setting : CANARY"
    elif failure == "version":
        ack = ACK if action == "insert" else "data-version : bb"
    else:
        after = {
            "permission": SettingsError("RAC_ACCESS_DENIED: CANARY"),
            "parse": "CANARY",
            "transport": CommandError("RAC_TIMEOUT: CANARY"),
        }[failure]
    rac.side_effect = [before, ack, after]
    with pytest.raises(CommandError, match="SERVICE_UNCONFIRMED") as exc:
        if action == "apply":
            m.activate_cluster(C, [ID], "aa", test=False)
        elif action == "remove":
            m.remove(**K, confirm=ID, expected_data_version="aa", test=False)
        else:
            m.ensure(**K, settings=LOWER, test=False)
    assert "CANARY" not in str(exc.value)
    assert len(writes(rac)) == 1 and not hasattr(exc.value, "changes")


@pytest.mark.parametrize(
    "peer",
    [
        f"setting : {C}\n\n",
        LOW.replace(ID, C).replace("ERP", "erp"),
        LOW.replace(ID, C).replace("ERP", "other").replace("18", "018"),
        LOW.replace(ID, C).replace("ERP", "other").replace("active : no\n", ""),
        LOW.replace(ID, C)
        .replace("ERP", "other")
        .replace("active : no", "active : maybe"),
        LOW.replace(ID, C)
        .replace("ERP", "other")
        .replace("service :", f"server_uuid : {C}\nservice :"),
        LOW.replace(ID, C)
        .replace("ERP", "other")
        .replace("service :", f"infobase : {S}\nservice :"),
    ],
)
@pytest.mark.parametrize("operation", ["list", "snapshot", "update"])
def test_complete_peer_identity(api, monkeypatch, peer, operation):
    from saltext.onec.modules import onec_service as inventory

    module, rac = api
    monkeypatch.setattr(inventory, "_Client", module._Client)
    rac.return_value = HIGH + peer + ("" if operation == "list" else V)
    with pytest.raises(SettingsError):
        if operation == "list":
            inventory.server_settings(C, S)
        elif operation == "snapshot":
            module.snapshot("server", C, S)
        else:
            module.update(**K, settings=LOWER, test=False)
    assert rac.call_count == 1 and not writes(rac)


def test_cluster_activation_matching_scope_and_peer(api):
    module, rac = api
    peer = ACTIVE.replace(ID, S).replace("ERP", "Peer")
    scoped = (CLUSTER + peer).replace("service :", f"cluster : {C.upper()}\nservice :")
    rac.side_effect = [scoped + V, "", ACTIVE + peer + V]
    assert module.activate_cluster(C, [ID], "aa", test=False) == {"activated": [ID]}
    assert len(writes(rac)) == 1


def test_cluster_activation_rejects_foreign_active_peer(api):
    module, rac = api
    peer = (
        ACTIVE.replace(ID, S)
        .replace("ERP", "Peer")
        .replace("service :", f"cluster_uuid : {S}\nservice :")
    )
    rac.return_value = CLUSTER + peer + V
    with pytest.raises(SettingsError, match="SERVICE_SCOPE"):
        module.activate_cluster(C, [ID], "aa", test=False)
    assert not writes(rac)


@pytest.mark.parametrize(
    "scope,raw,values",
    [
        ("server", LOW, {"max_service_data_size": 123, **LOWER}),
        (
            "server",
            LOW.replace("size : 123", "size : 0"),
            {"max_service_data_size": 0, **LOWER},
        ),
        (
            "cluster",
            CLUSTER,
            {
                "number_of_days_before_data_transfer": 7,
                "number_of_days_for_request_statistics_accumulation": 100,
                "number_of_requests_to_change_access_speed": 2,
                "service_data_write_servers_priority": "first-with-high-speed-data-access",
            },
        ),
    ],
)
def test_typed_settings_roundtrip_without_writes(api, scope, raw, values):
    import json

    module, rac = api
    rac.return_value = raw + V
    server = S if scope == "server" else None
    (row,) = module.snapshot(scope, C, server)["settings"]
    assert row["settings"] == values
    assert all(row[k] == str(v) for k, v in values.items())
    assert "private" not in str(row)
    kw = dict(
        scope=scope,
        cluster=C,
        server=server,
        service=18,
        infobase_name=row["infobase_name"],
        settings=json.loads(json.dumps(row["settings"])),
    )
    assert module.ensure(**kw) == module.update(**kw, test=False) == {}
    assert not writes(rac)


@pytest.mark.parametrize(
    "raw",
    [
        LOW.replace("size : 123", "size : 9223372036854775808"),
        LOW.replace("low", "CANARY"),
        LOW.replace("size : 123", "size : -1"),
        LOW.replace("size : 123", "size : 01"),
    ],
)
def test_invalid_provider_values_not_published(api, raw):
    module, rac = api
    rac.return_value = raw + V
    with pytest.raises(SettingsError, match="SERVICE_SCHEMA") as exc:
        module.snapshot("server", C, S)
    assert "CANARY" not in str(exc.value)


@pytest.mark.parametrize(
    "action,before,after,old,new",
    [
        ("insert", "", LOW, None, 123),
        ("update", LOW.replace("size : 123", "size : 0"), LOW, 0, 123),
        ("remove", LOW, "", 123, None),
    ],
)
def test_stable_typed_field_changes(api, action, before, after, old, new):
    module, rac = api
    ack = ACK.replace("bb", "aa") if action == "insert" else ""
    rac.side_effect = [before + V, before + V, ack, after + V, after + V]

    def change(test):
        if action == "remove":
            return module.remove(**K, confirm=ID, expected_data_version="aa", test=test)
        return module.ensure(**K, settings={"max_service_data_size": 123}, test=test)

    preview = change(True)
    assert not writes(rac)
    actual = change(False)
    expected = {"max_service_data_size": {"old": old, "new": new}}
    if action == "remove":
        expected["service_data_access_speed"] = {"old": "low", "new": None}
    assert preview["fields"] == actual["fields"] == expected
    assert "private" not in str(actual)
    assert change(False) == {} and len(writes(rac)) == 1


@pytest.mark.parametrize(
    "extra",
    [
        "max-service-data-size : CANARY",
        "service-data-access-speed : low",
        "scalability : CANARY",
    ],
)
def test_cluster_read_rejects_mixed_or_invalid_peer_fields(api, extra):
    from saltext.onec.clients.inventory import inventory

    module, rac = api
    peer = (
        ACTIVE.replace(ID, S).replace("ERP", "Peer").replace("scalability : no", extra)
    )
    rac.side_effect = [CLUSTER + peer, CLUSTER + peer + V]
    for reader in (
        lambda: inventory(
            module._Client({}, {}, None), "service-setting-cluster", C, None, None
        ),
        lambda: module.snapshot("cluster", C),
    ):
        with pytest.raises(SettingsError) as exc:
            reader()
        assert "CANARY" not in str(exc.value)
    assert not writes(rac)


@pytest.mark.parametrize("ack", [None, b"CANARY", {}, "setting : " + C])
def test_invalid_update_ack_does_not_confirm_matching_readback(api, ack):
    module, rac = api
    rac.side_effect = [HIGH + V, ack, LOW + V]
    with pytest.raises(CommandError, match="SERVICE_UNCONFIRMED") as exc:
        module.update(**K, settings=LOWER, test=False)
    assert "CANARY" not in str(exc.value) and len(writes(rac)) == 1


@pytest.mark.parametrize("failed", [False, True])
def test_state_uses_typed_plan_and_never_activates(api, monkeypatch, failed):
    from saltext.onec.states import onec_service_setting as state

    module, rac = api
    monkeypatch.setattr(
        state, "__salt__", {"onec_service_setting.update": module.update}
    )
    monkeypatch.setattr(state, "__opts__", dict(module.__opts__, test=True))
    supplied = {"max_service_data_size": 0}
    target = LOW.replace("size : 123", "size : 0")
    rac.side_effect = [
        LOW + V,
        LOW + V,
        LOW + V,
        "",
        CommandError("RAC_AUTH: CANARY") if failed else target + V,
        target + V,
    ]
    expected = module.update(**K, settings=supplied)
    plan = state.managed("lab-capacity", **K, settings=supplied)
    assert plan["result"] is None and plan["changes"] == expected
    assert not writes(rac)
    state.__opts__["test"] = False
    result = state.managed("lab-capacity", **K, settings=supplied)
    if failed:
        assert result["result"] is False and result["changes"] == {}
        assert "SERVICE_UNCONFIRMED" in result["comment"] and "CANARY" not in str(
            result
        )
    else:
        assert result["result"] is True and result["changes"] == expected
        repeat = state.managed("lab-capacity", **K, settings=supplied)
        assert repeat["result"] is True and repeat["changes"] == {}
    assert supplied == {"max_service_data_size": 0}
    assert [cmd[1] for cmd in writes(rac)] == ["update"]
