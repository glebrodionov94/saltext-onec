"""Synthetic RAC replies only; even mutation tests use an in-memory client."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients import session
from saltext.onec.clients.runtime import Runtime
from saltext.onec.utils.errors import SaltInputError
from saltext.onec.utils.transport import CommandError, SettingsError

C, P, IB, X, S = (f"{n:08x}-abcd-4abc-8abc-abcdefabcdef" for n in range(1, 6))
NIL = "00000000-0000-0000-0000-000000000000"
CONNECTION = f"connection: {X}\nprocess: {P}\ninfobase: {IB}\napplication: 1CV8C\nsession-number: 42"
SESSION = f"session: {S}\ninfobase: {IB}\napp-id: 1CV8C\nsession-id: 042"


def fixture_runtime(*responses):
    runtime = Runtime({}, {}, C.upper(), None, None)
    runtime.client = Mock()
    runtime.client.auth.return_value = []
    runtime.client.run.side_effect = responses
    return runtime


def actions(runtime):
    return [call.args[0][1] for call in runtime.client.run.call_args_list]


@pytest.mark.parametrize(
    "mode,record", [("process", f"process: {P}"), ("connection", CONNECTION)]
)
@pytest.mark.parametrize("operation", ["list", "info"])
def test_cluster_checked_before_projection(mode, record, operation):
    runtime = fixture_runtime(record + f"\ncluster: {IB}")
    with pytest.raises(SettingsError, match="cluster"):
        if operation == "list":
            runtime.inventory(mode)
        else:
            runtime.info(mode, P if mode == "process" else X)


@pytest.mark.parametrize("ib", ["", f"\ninfobase: {C}", "\ninfobase: private"])
def test_session_client_enforces_scope_for_every_row(ib):
    other = f"session: {X}" + ib
    runtime = fixture_runtime(SESSION + "\n\n" + other)
    with pytest.raises(SettingsError) as exc:
        session.sessions(runtime.client, C, infobase=IB.upper())
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("key", ["infobase", "connection", "process"])
def test_session_rejects_malformed_reference_before_projection(key):
    runtime = fixture_runtime(f"session: {S}\n{key}: private")
    with pytest.raises(SettingsError) as exc:
        session.session_info(runtime.client, C, S)
    assert "private" not in str(exc.value)


def test_scope_without_server_and_private_session_references():
    runtime = fixture_runtime(
        f"process: {P}\ncluster: {C.upper()}",
        SESSION + f"\nconnection: {X}\nprocess: {P}",
    )
    assert runtime.inventory("process", server=IB) == [{"process": P}]
    assert session.sessions(runtime.client, C, IB.upper()) == [
        {"session": S, "session-id": "042", "infobase": IB, "app-id": "1CV8C"}
    ]


@pytest.mark.parametrize(
    "extra",
    [f"session: {NIL}", "session:", "conn-id: 0", "app-id: RAS", "session-id: 43"],
)
def test_connection_conflicting_service_or_session_signals(extra):
    row = CONNECTION + "\n" + extra
    runtime = fixture_runtime(row, row, "", "")
    with pytest.raises(SettingsError):
        runtime.disconnect(P, X, IB, X)
    assert "disconnect" not in actions(runtime)


def test_connection_host_changed_during_verification():
    runtime = fixture_runtime(
        CONNECTION + "\nhost: one", CONNECTION + "\nhost: two", "", ""
    )
    with pytest.raises(SettingsError):
        runtime.disconnect(P, X, IB, X)
    assert actions(runtime) == ["list", "info"]


@pytest.mark.parametrize("key", ["process", "connection"])
@pytest.mark.parametrize("other", [C, NIL, "", None])
def test_session_binding_must_not_change(key, other):
    row = SESSION + f"\n{key}: {P}"
    detail = SESSION if other is None else SESSION + f"\n{key}: {other}"
    runtime = fixture_runtime(row, detail, "", "")
    with pytest.raises(SettingsError):
        session.terminate_session(runtime.client, C, S, S)
    assert actions(runtime) == ["list", "info"]


@pytest.mark.parametrize(
    "row",
    [
        SESSION.replace("042", "000"),
        SESSION.replace("042", "private"),
        SESSION + "\napplication: JobScheduler",
        SESSION + "\nsession-number: 0",
        SESSION + f"\nprocess: {NIL}",
        SESSION + "\nconnection:",
    ],
)
def test_session_incomplete_or_contradictory_identity(row):
    runtime = fixture_runtime(row, row, "", "")
    with pytest.raises(SettingsError) as exc:
        session.terminate_session(runtime.client, C, S, S)
    assert "terminate" not in actions(runtime)
    assert "private" not in str(exc.value)


def test_session_optional_bindings_match_without_export():
    row = SESSION + f"\nprocess: {P}\nconnection: {X}\nsession-number: 42"
    runtime = fixture_runtime(row, row.replace(P, P.upper()), "", "")
    assert session.terminate_session(runtime.client, C, S, S) is True
    assert actions(runtime) == ["list", "info", "terminate", "list"]


def mutate(runtime, mode):
    if mode == "session":
        return session.terminate_session(runtime.client, C, S, S)
    return runtime.disconnect(P, X, IB, X)


@pytest.mark.parametrize("mode,row", [("session", SESSION), ("connection", CONNECTION)])
@pytest.mark.parametrize(
    "code", ["RAC_SERVICE_CONNECTION", "RAC_TIMEOUT", "RAC_STDERR"]
)
@pytest.mark.parametrize("readback", ["", SettingsError("RAC_ACCESS_DENIED: private")])
def test_exit_or_failed_readback_cannot_hide_write_error(mode, row, code, readback):
    runtime = fixture_runtime(row, row, CommandError(code + ": private"), readback)
    with pytest.raises(CommandError, match=code) as exc:
        mutate(runtime, mode)
    assert "private" not in str(exc.value)
    assert actions(runtime) == [
        "list",
        "info",
        "terminate" if mode == "session" else "disconnect",
        "list",
    ]


@pytest.mark.parametrize("mode,row", [("session", SESSION), ("connection", CONNECTION)])
@pytest.mark.parametrize(
    "readback",
    ["private", CommandError("private"), SettingsError("RAC_ACCESS_DENIED: private")],
)
def test_post_write_failure_is_not_a_safe_retry(mode, row, readback):
    runtime = fixture_runtime(row, row, "", readback)
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED") as exc:
        mutate(runtime, mode)
    assert "private" not in str(exc.value)
    assert len(actions(runtime)) == 4


@pytest.mark.parametrize("mode,row", [("session", SESSION), ("connection", CONNECTION)])
def test_write_access_denied_is_not_reconciled(mode, row):
    runtime = fixture_runtime(row, row, SettingsError("RAC_ACCESS_DENIED: private"))
    with pytest.raises(SettingsError, match="RAC_ACCESS_DENIED") as exc:
        mutate(runtime, mode)
    assert "private" not in str(exc.value)
    assert len(actions(runtime)) == 3


@pytest.mark.parametrize(
    "mode,filters",
    [("process", {"cluster": IB}), ("connection", {"private": IB}), ("private", {})],
)
def test_unsupported_inventory_scope_never_reaches_rac(mode, filters):
    runtime = fixture_runtime("")
    with pytest.raises(SaltInputError) as exc:
        runtime.inventory(mode, **filters)
    assert "private" not in str(exc.value)
    assert not actions(runtime)


def test_unknown_detail_rejected_before_rac():
    runtime = fixture_runtime(f"private: {P}")
    with pytest.raises(SaltInputError) as exc:
        runtime.info("private", P)
    assert "private" not in str(exc.value)
    assert not actions(runtime)


def test_malformed_session_number_is_not_returned_as_text():
    runtime = fixture_runtime(SESSION.replace("042", "private"))
    with pytest.raises(SettingsError) as exc:
        session.sessions(runtime.client, C)
    assert "private" not in str(exc.value)


def test_unicode_lookalike_is_not_an_allowed_app():
    row = SESSION.replace("1CV8C", "1CV8ſ")
    runtime = fixture_runtime(row, row, "", "")
    with pytest.raises(SettingsError):
        session.terminate_session(runtime.client, C, S, S)
    assert actions(runtime) == ["list"]


@pytest.mark.parametrize("mode,row", [("session", SESSION), ("connection", CONNECTION)])
def test_failed_readback_identifies_both_stages(mode, row):
    runtime = fixture_runtime(
        row,
        row,
        CommandError("RAC_TIMEOUT: private"),
        SettingsError("RAC_ACCESS_DENIED: private"),
    )
    with pytest.raises(
        CommandError, match="RAC_UNCONFIRMED.*RAC_TIMEOUT.*RAC_ACCESS_DENIED"
    ) as exc:
        mutate(runtime, mode)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("mode,row", [("session", SESSION), ("connection", CONNECTION)])
def test_uuid_in_another_ib_is_not_absence(mode, row):
    runtime = fixture_runtime(row, row, "", row.replace(IB, C))
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED"):
        mutate(runtime, mode)
    assert runtime.client.run.call_args.args[0] == [mode, "list", f"--cluster={C}"]


def test_missing_session_is_a_noop():
    runtime = fixture_runtime("")
    assert session.terminate_session(runtime.client, C, S, S) is False
    assert actions(runtime) == ["list"]


def test_detail_explicitly_unassigned_session_is_not_omission():
    runtime = fixture_runtime(CONNECTION, CONNECTION + "\nsession:", "", "")
    with pytest.raises(SettingsError):
        runtime.disconnect(P, X, IB, X)
    assert actions(runtime) == ["list", "info"]
