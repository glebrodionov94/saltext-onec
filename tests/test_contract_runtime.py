"""Runtime safety through Salt entry points and synthetic RAC responses."""

from unittest.mock import Mock

import pytest

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_connection as conn
from saltext.onec.modules import onec_health as health
from saltext.onec.modules import onec_license as licenses
from saltext.onec.modules import onec_lock as lock
from saltext.onec.modules import onec_manager as manager
from saltext.onec.modules import onec_process as process
from saltext.onec.modules import onec_session as session
from saltext.onec.utils.errors import CommandError, SaltInputError, SettingsError

C, P, IB, X, S = (f"{n:08x}-abcd-4abc-8abc-abcdefabcdef" for n in range(1, 6))
NIL = "00000000-0000-0000-0000-000000000000"
SESSION = f"session: {S}\ninfobase: {IB}\napp-id: 1CV8C\nsession-id: 0042"
CONNECTION = f"connection: {X}\nprocess: {P}\ninfobase: {IB}\napplication: 1CV8C\nsession-number: 42"


@pytest.fixture
def rac(monkeypatch, private_minion):
    run = Mock(return_value="")
    monkeypatch.setattr(RacClient, "run", run)
    return run


@pytest.mark.parametrize(
    "fn,kwargs",
    [
        (manager.list_, {"cluster": NIL}),
        (manager.info, {"manager": None}),
        (process.list_, {"server": False}),
        (process.info, {"process": ""}),
        (conn.list_, {"infobase": NIL}),
        (conn.list_, {"process": "private"}),
        (conn.info, {"connection": {}}),
        (lock.list_, {"connection": NIL}),
        (lock.list_, {"session": 0}),
        (lock.list_, {"infobase": []}),
        (licenses.list_, {"server": NIL}),
        (licenses.list_, {"source": "session", "session": NIL}),
        (licenses.list_, {"source": "session", "process": P}),
        (licenses.list_, {"source": "session", "session": S, "infobase": IB}),
        (session.list_, {"infobase": NIL}),
        (session.list_, {"user_name": False}),
        (session.info, {"session": NIL}),
        (session.terminate, {"session": S, "confirm": P}),
        (session.terminate, {"session": S, "confirm": S, "error_message": ""}),
        (session.terminate, {"session": S, "confirm": S, "infobase": NIL}),
        (
            conn.disconnect,
            {"process": P, "connection": X, "infobase": IB, "confirm": S},
        ),
        (health.check, {"cluster": NIL}),
        (health.check, {"require_same_version": 1}),
    ],
)
def test_invalid_request_before_io(fn, kwargs, rac, monkeypatch):
    fail = Mock(side_effect=AssertionError("unexpected I/O"))
    monkeypatch.setattr(health, "__salt__", {"onec.version": fail})
    for module in (conn, session):
        monkeypatch.setattr(module, "_writer", fail)
    with pytest.raises(SaltInputError) as error:
        fn(**({"cluster": C} | kwargs))
    assert "private" not in str(error.value)
    fail.assert_not_called()
    rac.assert_not_called()


@pytest.mark.parametrize(
    "mode,record", [("session", SESSION), ("connection", CONNECTION)]
)
@pytest.mark.parametrize("failure", [False, True])
def test_canonical_confirm_single_attempt_even_after_timeout(
    rac, mode, record, failure
):
    rac.side_effect = [
        record,
        record,
        CommandError("RAC_TIMEOUT: private") if failure else "",
        "",
    ]

    def invoke():
        if mode == "session":
            return session.terminate(C.upper(), S, S.upper(), infobase=IB.upper())
        return conn.disconnect(C.upper(), P.upper(), X.upper(), IB.upper(), X)

    if failure:
        with pytest.raises(CommandError, match="RAC_TIMEOUT") as error:
            invoke()
        assert "private" not in str(error.value)
    else:
        assert invoke() is True
    args = [call.args[0] for call in rac.call_args_list]
    assert [a[1] for a in args] == [
        "list",
        "info",
        "terminate" if mode == "session" else "disconnect",
        "list",
    ]
    assert all(f"--cluster={C}" in a for a in args)
    assert f"--{mode}={S if mode == 'session' else X}" in args[2]


@pytest.mark.parametrize(
    "source,parent", [("process", "server"), ("session", "infobase")]
)
def test_licenses_require_real_owner_but_keep_multiplicity(rac, source, parent):
    row = f"{source}: {P.upper()}\nlicense-number: private\nlicense-quantity: 1"
    rac.return_value = row + "\n\n" + row
    assert (
        licenses.list_(C, source=source, **{parent: IB.upper()})
        == [{source: P, "license_quantity": 1}] * 2
    )
    assert f"--{parent}={IB}" in rac.call_args.args[0]
    rac.return_value = row + "\n\n" + row.replace(P.upper(), NIL)
    with pytest.raises(SettingsError) as exc:
        licenses.list_(C, source=source)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize(
    "fn,kwargs,record",
    [
        (
            licenses.list_,
            {"source": "session", "infobase": IB},
            f"session: {S}\ninfobase: {NIL}",
        ),
        (licenses.list_, {"server": IB}, f"process: {P}\nserver: {X}"),
        (process.list_, {"server": IB}, f"process: {P}\nserver: {X}"),
        (
            lock.list_,
            {"session": S},
            f"connection: {NIL}\nsession: {NIL}\nobject: {X}\nlocked: timestamp",
        ),
        (
            lock.list_,
            {"connection": X, "infobase": IB},
            f"connection: {X}\nsession: {NIL}\nobject: {P}\nlocked: timestamp\ninfobase: {C}",
        ),
        (conn.list_, {"infobase": IB, "process": P}, f"connection: {X}\nprocess: {P}"),
        (session.list_, {"infobase": IB}, f"session: {S}"),
        (manager.list_, {}, f"manager: {X}\ncluster: {P}"),
    ],
)
def test_scope_conflicts_are_provider_errors(rac, fn, kwargs, record):
    rac.return_value = record
    with pytest.raises(SettingsError):
        fn(C, **kwargs)
    rac.assert_called_once()


def test_lock_unreported_infobase_is_not_invented(rac):
    rac.return_value = (
        f"connection: {X}\nsession: {NIL}\nobject: {P}\nlocked: timestamp"
    )
    assert lock.list_(
        C,
        infobase=IB.upper(),
        connection=X.upper(),
        rac_connection={"ras": "fixture:1545"},
    ) == [{"connection": X, "session": NIL, "object": P, "locked": "timestamp"}]
    assert rac.call_args.args[0][-2:] == [f"--infobase={IB}", f"--connection={X}"]


@pytest.mark.parametrize(
    "fn, record",
    [
        (conn.list_, f"connection: {X}\nsession-id: private"),
        (session.list_, f"session: {S}\nsession-number: private"),
        (session.list_, SESSION + "\nsession-number: 43"),
        (conn.list_, CONNECTION + "\nsession-id: 0043"),
    ],
)
def test_invalid_secondary_numbers_never_pass_projection(rac, fn, record):
    rac.return_value = record
    with pytest.raises(SettingsError) as error:
        fn(C)
    assert "private" not in str(error.value)


def test_numeric_correlation_never_replaces_string_identity(rac):
    row = SESSION + f"\nsession-number: 42\nconnection: {X}\nprocess: {P}"
    peer = CONNECTION + f"\nsession-id: 0042\nsession: {S}"
    rac.side_effect = [row, row, peer, peer]
    result = session.list_(C, infobase=IB.upper())[0]
    assert result == session.info(C, result["session"])
    assert result["session_id"] == "0042"
    assert "connection" not in result and "process" not in result
    link = conn.list_(C, process=P, infobase=IB)[0]
    assert link == conn.info(C, link["connection"])
    assert link["session"] == result["session"]
    assert link["session_number"] == int(result["session_id"])
    rac.reset_mock()
    rac.side_effect = [row, row.replace("0042", "42")]
    with pytest.raises(SettingsError, match="SESSION_CONFLICT"):
        session.terminate(C, S, S)
    assert [call.args[0][1] for call in rac.call_args_list] == ["list", "info"]


@pytest.mark.parametrize(
    "fn,kwargs",
    [
        (process.list_, {"server": NIL}),
        (manager.info, {"manager": NIL}),
        (session.list_, {"infobase": NIL}),
        (licenses.list_, {"source": "session", "infobase": NIL}),
    ],
)
def test_bad_selector_precedes_credential_lookup(fn, kwargs, monkeypatch, rac):
    lookup = Mock(side_effect=AssertionError("credential lookup"))
    monkeypatch.setattr(RacClient, "auth", lookup)
    with pytest.raises(SaltInputError):
        fn(C, auth="reader", **kwargs)
    lookup.assert_not_called()
    rac.assert_not_called()


@pytest.mark.parametrize(
    "bad", [None, "server", "cluster", "duplicate", "version", "nil"]
)
def test_health_checks_provider_scope_and_only_returns_valid_versions(monkeypatch, bad):
    main = dict(server=S, status="active", enabled="yes", using="main")
    servers = [main]
    if bad == "server":
        main["cluster"] = P
    if bad == "duplicate":
        servers.append(dict(main, server=S.upper()))
    if bad == "nil":
        servers.append({"server": NIL})
    calls = {
        "onec.version": Mock(return_value="8.5.1.1423"),
        "onec_agent.version": Mock(
            return_value="private" if bad == "version" else "8.5.1.1423"
        ),
        "onec_cluster.list": Mock(
            return_value=[{"cluster": NIL if bad == "cluster" else C}]
        ),
        "onec_server.list": Mock(return_value=servers),
    }
    monkeypatch.setattr(health, "__salt__", calls)
    monkeypatch.setattr(health, "__context__", {})
    result = health.check(cluster=C.upper())
    assert "private" not in str(result)
    if bad:
        assert not result["healthy"] and health.__context__["retcode"] == 1
    else:
        assert result["healthy"] and result["cluster"] == C
        assert calls["onec_server.list"].call_args.kwargs["cluster"] == C


@pytest.mark.parametrize(
    "fn,args",
    [
        (session.terminate, (C, S, S.upper())),
        (conn.disconnect, (C, P, X, IB, X.upper())),
    ],
)
def test_busy_writer_blocks_valid_target_before_inventory(
    rac, private_minion, fn, args
):
    from saltext.onec.utils.writer import writer

    with (
        writer({"cachedir": private_minion}),
        pytest.raises(SettingsError, match="ONEC_BUSY"),
    ):
        fn(*args)
    rac.assert_not_called()
