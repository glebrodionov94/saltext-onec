"""Read-only RAC 8.5.1 compatibility; all CLI output here is synthetic."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import rac
from saltext.onec.modules import onec_service as service
from saltext.onec.modules import onec_service_setting as setting
from saltext.onec.utils import transport
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError

C = "12345678-1234-1234-1234-123456789abc"
S = "22345678-1234-1234-1234-123456789abc"
ID = "32345678-1234-1234-1234-123456789abc"
HELP = "help   Help\nservice-setting   Working server settings\n"
UNSUPPORTED = "RAC_UNSUPPORTED: RAC rejected the request"
ENDPOINT = "example.invalid:1545"


@pytest.fixture
def cli(monkeypatch, private_minion, tmp_path):
    profile = {"bin_dir": str(tmp_path), "ras": ENDPOINT}
    creds = {"operator": {"user": "reader", "password": "private"}}
    for module in (service, setting):
        module.__opts__["onec"] = {"profiles": {"legacy": profile}}
        monkeypatch.setattr(module, "__pillar__", {"onec": {"credentials": creds}})
    execute = Mock()
    monkeypatch.setattr(rac, "run", execute)
    monkeypatch.setattr(transport, "run", execute)
    return execute


def read(snapshot):
    if snapshot:
        return setting.snapshot(
            "server", C, server=S, auth="operator", profile="legacy"
        )
    return service.server_settings(C, S, auth="operator", profile="legacy")


@pytest.mark.parametrize("snapshot", [False, True])
def test_legacy_empty_server_list(cli, snapshot):
    cli.side_effect = [CommandError(UNSUPPORTED), HELP, ""]
    result = read(snapshot)
    assert result == ({"settings": [], "data_version": None} if snapshot else [])
    modern, help_call, legacy = [call.args for call in cli.call_args_list]
    conn = modern[0]
    assert conn.ras == ENDPOINT
    assert modern[2][:2] == ["service-setting-server", "list"]
    assert ("--get-data-version" in modern[2]) == snapshot
    assert help_call == (conn, "rac", ["help"])
    assert legacy[:2] == (conn, "rac")
    assert legacy[2][:2] == ["service-setting", "list"]
    assert legacy[2][-1] == ENDPOINT
    assert sorted(legacy[2][2:-1]) == sorted(
        [
            "--cluster=" + C,
            "--server=" + S,
            "--cluster-user=reader",
            "--cluster-pwd=private",
        ]
    )


ROW = (
    f"setting : {ID}\nservice-name : SessionService\ninfobase-name : ERP\n"
    "service-data-dir : C:\\private\\data\n"
)


@pytest.mark.parametrize("snapshot", [False, True])
def test_legacy_named_record_is_not_a_numeric_service(cli, snapshot):
    cli.side_effect = [
        CommandError(UNSUPPORTED),
        HELP,
        ROW + f"server : {S}\ncluster : {C}\n",
    ]
    result = read(snapshot)
    expected = [
        {"setting": ID, "service_name": "SessionService", "infobase_name": "ERP"}
    ]
    assert result == (
        {"settings": expected, "data_version": None} if snapshot else expected
    )


@pytest.mark.parametrize(
    "bad",
    [
        "private",
        ROW.replace(ID, "00000000-0000-0000-0000-000000000000"),
        ROW.replace("setting", "other"),
        ROW.replace("service-name", "service"),
        ROW.replace("SessionService", ""),
        ROW.replace("infobase-name : ERP\n", ""),
        ROW.replace("SessionService", "C:\\private"),
        ROW.replace("ERP", "/private/data"),
        ROW + "password : private\n",
        ROW + "data-version : aa\n",
        ROW + f"server : {C}\n",
        ROW + f"cluster : {S}\n",
        ROW + "\n" + ROW,
        ROW + "\n" + ROW.replace(ID, S).replace("ERP", "erp"),
    ],
)
def test_unknown_or_ambiguous_schema_fails_closed(cli, bad):
    cli.side_effect = [CommandError(UNSUPPORTED), HELP, bad]
    with pytest.raises(SettingsError) as error:
        read(True)
    assert "private" not in str(error.value)
    assert cli.call_count == 3


@pytest.mark.parametrize("snapshot", [False, True])
@pytest.mark.parametrize(
    "response",
    [
        CommandError("RAC_FAILED: unclassified"),
        CommandError("RAC_TIMEOUT: timeout"),
        SettingsError("RAC_ACCESS_DENIED: denied"),
        CommandError("RAC_AUTH_CLUSTER: failed"),
        CommandError("RAC_FAILED: RAC_UNSUPPORTED"),
        "unparsed output",
    ],
)
def test_no_downgrade_on_other_failures(cli, snapshot, response):
    cli.side_effect = [response]
    with pytest.raises((CommandError, SettingsError)):
        read(snapshot)
    assert cli.call_count == 1


@pytest.mark.parametrize(
    "help_text",
    [
        "help   Help\nserver   Server\n",
        HELP + "service-setting-server   Scoped settings\n",
        "service-setting   Working server settings\n",
        CommandError("RAC_TIMEOUT: timeout"),
    ],
)
def test_unconfirmed_legacy_mode_never_queried(cli, help_text):
    cli.side_effect = [CommandError(UNSUPPORTED), help_text]
    with pytest.raises((CommandError, SettingsError)):
        read(True)
    assert cli.call_count == 2


@pytest.mark.parametrize("snapshot", [False, True])
def test_cluster_is_never_server(cli, snapshot):
    cli.side_effect = [CommandError(UNSUPPORTED)]
    with pytest.raises(CommandError, match="RAC_UNSUPPORTED"):
        if snapshot:
            setting.snapshot("cluster", C, profile="legacy")
        else:
            service.cluster_settings(C, profile="legacy")
    assert cli.call_count == 1


@pytest.mark.parametrize("func", [setting.ensure, setting.update, setting.remove])
@pytest.mark.parametrize("test", [True, False])
def test_mutations_require_scoped_versioned_read(cli, func, test):
    cli.side_effect = [CommandError(UNSUPPORTED)]
    kwargs = (
        {"confirm": ID, "expected_data_version": "aa"}
        if func is setting.remove
        else {"settings": {"service_data_access_speed": "low"}}
    )
    with pytest.raises(CommandError, match="RAC_UNSUPPORTED"):
        func("server", C, 18, "ERP", server=S, profile="legacy", test=test, **kwargs)
    assert cli.call_count == 1
    assert cli.call_args.args[2] == [
        "service-setting-server",
        "list",
        "--cluster=" + C,
        "--server=" + S,
        "--get-data-version",
        ENDPOINT,
    ]


@pytest.mark.parametrize("snapshot", [False, True])
def test_mixed_scope_advertisement_is_not_legacy(cli, snapshot):
    cli.side_effect = [
        CommandError(UNSUPPORTED),
        HELP + "service-setting-cluster   Cluster settings\n",
        "",
    ]
    with pytest.raises(CommandError, match="RAC_UNSUPPORTED"):
        read(snapshot)
    assert cli.call_count == 2


@pytest.mark.parametrize(
    "bad", [None, "server", "00000000-0000-0000-0000-000000000000"]
)
def test_server_binding_is_required_before_any_command(cli, bad):
    with pytest.raises(InvocationError):
        setting.snapshot("server", C, server=bad, profile="legacy")
    with pytest.raises(InvocationError):
        service.server_settings(C, bad, profile="legacy")
    cli.assert_not_called()


def test_rejected_version_flag_alone_keeps_scoped_mode(cli):
    cli.side_effect = [transport.VersionFlagUnsupported("RAC_VERSION_REQUIRED"), ""]
    assert read(True) == {"data_version": None, "settings": []}
    versioned, plain = [call.args[2] for call in cli.call_args_list]
    assert plain[:2] == ["service-setting-server", "list"]
    assert versioned == [*plain[:-1], "--get-data-version", ENDPOINT]


def test_legacy_read_failure_is_not_empty(cli):
    cli.side_effect = [
        CommandError(UNSUPPORTED),
        HELP,
        CommandError("RAC_AUTH: failed"),
    ]
    with pytest.raises(CommandError, match="RAC_AUTH"):
        read(False)
    assert cli.call_count == 3


@pytest.mark.parametrize("snapshot", [False, True])
@pytest.mark.parametrize("active", ["no", "yes"])
def test_windows_server_setting_validates_but_does_not_publish_activation(
    cli, snapshot, active
):
    # Sanitized 8.5.1.1423 shape. A fresh setting returned active=no.
    raw = (
        f"setting : {ID}\r\nservice-name : LicenseService\r\ninfobase-name : \r\n"
        f"service-data-dir : C:\\private\\data\r\nactive : {active}\r\n"
    )
    cli.side_effect = [CommandError(UNSUPPORTED), HELP, raw]
    result = read(snapshot)
    expected = [{"setting": ID, "service_name": "LicenseService", "infobase_name": ""}]
    assert result == (
        {"settings": expected, "data_version": None} if snapshot else expected
    )
    assert cli.call_count == 3


@pytest.mark.parametrize("active", ["", "private", "no\nactive : yes", "1"])
def test_reject_invalid_legacy_activation_in_peer(cli, active):
    peer = ROW.replace(ID, S).replace("ERP", "Peer")
    cli.side_effect = [
        CommandError(UNSUPPORTED),
        HELP,
        ROW + "\n" + peer + f"active : {active}\n",
    ]
    with pytest.raises(SettingsError) as error:
        read(True)
    assert "private" not in str(error.value)
    assert cli.call_count == 3
