"""Exercise runtime Salt entry points through the real client, never a live write."""

from importlib import import_module
from unittest.mock import Mock

import pytest

from saltext.onec.clients import rac
from saltext.onec.utils.errors import SaltInputError
from saltext.onec.utils.transport import SettingsError

C = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
P = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
IB = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
X = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
ZERO = "00000000-0000-0000-0000-000000000000"
ENDPOINT = "fixture:1545"
BASE = [f"--cluster={C}", "--cluster-user=u", "--cluster-pwd=secret"]
AUTH = {"auth": "reader", "profile": "lab"}


@pytest.fixture
def api(monkeypatch, tmp_path):
    run = Mock(return_value="")
    monkeypatch.setattr(rac, "run", run)
    profile = {"bin_dir": str(tmp_path), "ras": ENDPOINT}
    opts = {
        "cachedir": str(tmp_path),
        "onec": {
            "profiles": {"lab": profile, "other": dict(profile, ras="other:1545")}
        },
    }
    pillar = {"onec": {"credentials": {"reader": {"user": "u", "password": "secret"}}}}

    def load(name):
        module = import_module("saltext.onec.modules.onec_" + name)
        assert module.__func_alias__["list_"] == "list"
        monkeypatch.setattr(module, "__opts__", opts)
        monkeypatch.setattr(module, "__pillar__", pillar)
        return module, run

    return load


def test_process_list(api):
    mod, run = api("process")
    run.return_value = f"""process              : {P.upper()}
turned-on            : yes
running              : yes
available-perfomance : 227
connections          : 0
memory-size          : 177108
avg-threads          : 0.062
reserve              : no
cluster-pwd          : secret
future-field         : secret
"""
    assert mod.list_(C.upper(), server=IB, **AUTH) == [
        {
            "process": P,
            "turned_on": True,
            "running": True,
            "available_performance": 227,
            "connections": 0,
            "memory_size": 177108,
            "avg_threads": 0.062,
            "reserve": False,
        }
    ]
    assert run.call_args.args[1:] == (
        "rac",
        ["process", "list", *BASE, f"--server={IB}", ENDPOINT],
    )


@pytest.mark.parametrize(
    "mode,fields,expected",
    [
        (
            "manager",
            "pid: 1234\nusing: main\nhost: host1\nport: 1541",
            {"pid": 1234, "using": "main", "host": "host1", "port": 1541},
        ),
        (
            "process",
            "running: no\navg-call-time: 0,25",
            {"running": False, "avg_call_time": 0.25},
        ),
        (
            "connection",
            f"connID: 7\napplication: RAS\nprocess: {P}\ninfo-base: {IB}\nsession-number: 0",
            {
                "conn_id": 7,
                "application": "RAS",
                "process": P,
                "infobase": IB,
                "session_number": 0,
            },
        ),
    ],
)
def test_info_and_list(api, mode, fields, expected):
    mod, run = api(mode)
    run.return_value = f"{mode}: {X}\n{fields}\npassword: secret\nprivate-key: secret"
    expected[mode] = X
    assert mod.info(C, X.upper(), **AUTH) == expected
    assert run.call_args.args[-1] == [mode, "info", *BASE, f"--{mode}={X}", ENDPOINT]
    assert mod.list_(C, profile="lab") == [expected]
    assert run.call_args.args[-1] == [mode, "list", BASE[0], ENDPOINT]


@pytest.mark.parametrize(
    "output",
    [
        "",
        f"process: {IB}",
        f"process: {P}\n\nprocess: {IB}",
        f"process: {P}\n\nprocess: {P}",
    ],
)
def test_info_must_match_one(api, output):
    mod, run = api("process")
    run.return_value = output
    with pytest.raises(SettingsError):
        mod.info(C, P, **AUTH)


@pytest.mark.parametrize(
    "field",
    [
        "running: maybe",
        "memory-size: secret",
        "avg-threads: NaN",
        "avg-threads: inf",
        "available-perfomance: 1\navailable-performance: 2",
    ],
)
def test_invalid_types_and_aliases_do_not_leak(api, field):
    mod, run = api("process")
    run.return_value = f"process: {P}\n{field}"
    with pytest.raises(SettingsError) as error:
        mod.list_(C, **AUTH)
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("invalid", [None, "", "*", ZERO, "--cluster-pwd=secret", [C]])
def test_bad_cluster_rejected(api, invalid):
    mod, run = api("process")
    with pytest.raises(SaltInputError):
        mod.list_(invalid, **AUTH)
    run.assert_not_called()


def test_connection_filter_and_mismatch(api):
    mod, run = api("connection")
    run.return_value = f"connection: {X}\nprocess: {P}\ninfobase: {IB}"
    assert mod.list_(C, process=P, infobase=IB, **AUTH) == [
        {"connection": X, "process": P, "infobase": IB}
    ]
    assert run.call_args.args[-1] == [
        "connection",
        "list",
        *BASE,
        f"--process={P}",
        f"--infobase={IB}",
        ENDPOINT,
    ]
    with pytest.raises(SettingsError):
        mod.list_(C, infobase=X, **AUTH)


def test_services_no_assignment_and_shared_manager(api):
    mod, run = api("service")
    run.return_value = f"""type: 0
main-only: 0
manager: {P}
descr: "Сервис лицензирования"
secret-field: secret

type: 1
main-only: 1
manager: {P}

type: 2
main-only: 0
manager:
"""
    assert mod.list_(C, **AUTH) == [
        {"type": 0, "main_only": False, "manager": P, "descr": "Сервис лицензирования"},
        {"type": 1, "main_only": True, "manager": P},
        {"type": 2, "main_only": False, "manager": None},
    ]
    assert run.call_args.args[-1] == ["service", "list", *BASE, ENDPOINT]


def test_lock_zero_and_repeated_identifiers(api):
    mod, run = api("lock")
    run.return_value = (
        f"connection: {ZERO}\nsession: {ZERO}\nobject: {ZERO}\n"
        'locked: 2026-01-01T10:11:12\ndescr: "Менеджер"\nkey: secret\n\n'
    ) * 2
    assert (
        mod.list_(C, **AUTH)
        == [
            {
                "connection": ZERO,
                "session": ZERO,
                "object": ZERO,
                "locked": "2026-01-01T10:11:12",
                "descr": "Менеджер",
            }
        ]
        * 2
    )
    run.return_value = ""
    assert mod.list_(C, infobase=IB, connection=X, session=P, **AUTH) == []
    assert run.call_args.args[-1] == [
        "lock",
        "list",
        *BASE,
        f"--infobase={IB}",
        f"--connection={X}",
        f"--session={P}",
        ENDPOINT,
    ]


@pytest.mark.parametrize(
    "mode,output",
    [
        ("service", "manager: "),
        ("service", "type: 1\nmain-only: 2\nmanager:"),
        ("lock", f"connection: {X}"),
        ("lock", "secret: secret"),
        ("license", "license-key: secret"),
    ],
)
def test_unidentified_record_rejected(api, mode, output):
    mod, run = api(mode)
    run.return_value = output
    with pytest.raises(SettingsError) as error:
        mod.list_(C, **AUTH)
    assert "secret" not in str(error.value)


@pytest.mark.parametrize(
    "source,filter_name", [("process", "server"), ("session", "infobase")]
)
def test_licenses_only_safe_fields_and_exact_mode(api, source, filter_name):
    mod, run = api("license")
    run.return_value = (
        f"{source}: {P}\nlicense-type: Client\nlicense-quantity: 2\n"
        "license-series: secret\nlicense-number: secret\nlicense-key: secret\n"
        "file-name: secret\nfull-presentation: secret\n\n"
    ) * 2
    assert (
        mod.list_(C, source=source, **{filter_name: IB}, **AUTH)
        == [{source: P, "license_type": "Client", "license_quantity": 2}] * 2
    )
    assert run.call_args.args[-1] == [
        source,
        "list",
        *BASE,
        f"--{filter_name}={IB}",
        "--licenses",
        ENDPOINT,
    ]
    run.return_value = ""
    assert mod.list_(C, source=source, **{source: P}, **AUTH) == []
    assert run.call_args.args[-1] == [
        source,
        "info",
        *BASE,
        f"--{source}={P}",
        "--licenses",
        ENDPOINT,
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"source": "other"},
        {"source": "session", "server": IB},
        {"infobase": IB},
        {"server": P, "process": X},
        {"session": X},
    ],
)
def test_license_scope_cannot_widen(api, kwargs):
    mod, run = api("license")
    with pytest.raises(SaltInputError):
        mod.list_(C, **kwargs, **AUTH)
    run.assert_not_called()


TARGET = {"cluster": C, "connection": X, "process": P, "infobase": IB, **AUTH}
USER = f"connection: {X}\nprocess: {P}\ninfobase: {IB}\napplication: 1CV8C\nsession-number: 42"


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"confirm": True},
        {"confirm": P},
        {"confirm": "*"},
        {"confirm": X, "process": ZERO},
        {"confirm": X, "infobase": None},
        {"confirm": X, "connection": [X]},
        {"confirm": X, "cluster": None},
    ],
)
def test_disconnect_requires_confirmed_unique_target(api, changes):
    mod, run = api("connection")
    with pytest.raises(SaltInputError):
        mod.disconnect(**(TARGET | changes))
    run.assert_not_called()


@pytest.mark.parametrize(
    "record",
    [
        USER.replace("1CV8C", "RAS"),
        USER.replace("1CV8C", "JobScheduler").replace("42", "0"),
        USER.replace("1CV8C", "JobScheduler"),
        USER.replace("1CV8C", "UnknownService"),
        USER.replace("1CV8C", "BackgroundJob"),
        USER.replace("42", "0"),
        USER.split("session-number")[0],
        USER.split("application")[0],
        USER.replace(P, C),
        USER.replace(IB, C),
        USER.replace(X, C),
        USER + "\n\n" + USER,
        "",
        "bad response",
    ],
)
def test_disconnect_rejects_protected_or_unproven_records(api, record):
    mod, run = api("connection")
    run.return_value = record
    with pytest.raises(SettingsError):
        mod.disconnect(**TARGET, confirm=X)
    assert all(call.args[-1][1] == "list" for call in run.call_args_list)


@pytest.mark.parametrize(
    "change",
    [
        USER.replace(P, C),
        USER.replace(IB, C),
        USER.replace("1CV8C", "RAS"),
        USER.replace("42", "43"),
        "",
    ],
)
def test_disconnect_rechecks_detail_before_write(api, change):
    mod, run = api("connection")
    run.side_effect = [USER, change]
    with pytest.raises(SettingsError):
        mod.disconnect(**TARGET, confirm=X)
    assert [call.args[-1][1] for call in run.call_args_list] == ["list", "info"]


def test_disconnect_exactly_once_and_readback(api):
    mod, run = api("connection")
    other = USER.replace(X, C).replace("1CV8C", "RAS")
    run.side_effect = [other + "\n\n" + USER, USER, "secret", other]
    assert mod.disconnect(**TARGET, confirm=X) is True
    inventory = ["connection", "list", *BASE, ENDPOINT]
    assert [call.args[-1] for call in run.call_args_list] == [
        inventory,
        ["connection", "info", *BASE, f"--connection={X}", ENDPOINT],
        [
            "connection",
            "disconnect",
            *BASE,
            f"--process={P}",
            f"--connection={X}",
            ENDPOINT,
        ],
        inventory,
    ]


def test_disconnect_no_retry_on_uncertain_result(api):
    from saltext.onec.utils.transport import CommandError

    mod, run = api("connection")
    run.side_effect = [USER, USER, CommandError("RAC_TIMEOUT"), USER]
    with pytest.raises(CommandError):
        mod.disconnect(**TARGET, confirm=X)
    assert [call.args[-1][1] for call in run.call_args_list] == [
        "list",
        "info",
        "disconnect",
        "list",
    ]


def test_connection_unassigned_service_is_readable_but_protected(api):
    mod, run = api("connection")
    run.return_value = (
        f"connection: {X}\nprocess: \ninfobase: \napplication: RAS\nsession-number: 0"
    )
    assert mod.list_(C, **AUTH) == [
        {
            "connection": X,
            "process": None,
            "infobase": None,
            "application": "RAS",
            "session_number": 0,
        }
    ]
    with pytest.raises(SettingsError):
        mod.disconnect(**TARGET, confirm=X)
    assert [call.args[-1][1] for call in run.call_args_list] == ["list", "list"]


def test_disconnect_session_identity_changed(api):
    mod, run = api("connection")
    run.side_effect = [USER + f"\nsession: {C}", USER + f"\nsession: {IB}", "", ""]
    with pytest.raises(SettingsError):
        mod.disconnect(**TARGET, confirm=X)
    assert [call.args[-1][1] for call in run.call_args_list] == ["list", "info"]


def test_disconnect_unconfirmed_success(api):
    from saltext.onec.utils.transport import CommandError

    mod, run = api("connection")
    run.side_effect = [USER, USER, "", USER]
    with pytest.raises(CommandError, match="RAC_UNCONFIRMED"):
        mod.disconnect(**TARGET, confirm=X)
    assert run.call_count == 4


def test_license_read_mismatched_scope(api):
    mod, run = api("license")
    run.return_value = f"session: {X}\ninfobase: {IB}\nlicense-number: secret"
    with pytest.raises(SettingsError):
        mod.list_(C, source="session", infobase=P, **AUTH)
    with pytest.raises(SettingsError):
        mod.list_(C, source="session", session=P, **AUTH)
