"""Internal RAC infobase operations; client is bound by the caller."""

import re
import time

from saltext.onec.utils.errors import (
    WRITE_ERRORS,
    InvocationError,
    PartialChangeError,
    is_refusal,
)
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import created_id as _created_id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import VersionConflict
from saltext.onec.utils.validation import _test, input_id
from saltext.onec.utils.validation import _text as _rac_text
from saltext.onec.utils.validation import write_policy as _policy

from . import updates
from .common import (
    _cluster,
    _diff,
    _named,
    _one,
    _options,
    _pick,
    _version,
    _version_guard,
)


def _text(value, empty=False):
    try:
        return _rac_text(value, empty)
    except _Invalid:
        raise InvocationError("INPUT_INVALID: invalid RAC string") from None


def _reference(value):
    if value is not None and (
        not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9_-]+", value)
    ):
        raise InvocationError("INPUT_INVALID: invalid credential reference")


def _check_scope(rows, cluster_flag):
    # Cluster-scoped RAC output may omit the cluster, but may not contradict it.
    if any(
        "cluster" in row and "--cluster=" + _id(row["cluster"]) != cluster_flag
        for row in rows
    ):
        raise _Invalid("IB_SCOPE: response belongs to another cluster")


def infobases(client, cluster, auth=None):
    """List registrations, not physical databases."""
    _reference(auth)
    out = client.run(
        ["infobase", "summary", "list", _cluster(cluster), *client.auth(auth)],
    )
    rows, version = _rows(out, "infobase")
    if version is not None or any(not row.get("name") for row in rows):
        raise _Invalid("Unexpected infobase listing")
    _check_scope(rows, _cluster(cluster))
    return _pick(rows, "infobase name")


def _registrations(entries):
    return {entry["infobase"]: entry["name"] for entry in entries}


def infobase_info(client, cluster, infobase, auth=None, *, allow_plain=False):
    """Get non-secret connection identity and blocking settings."""
    _reference(auth)
    row = _detail(client, cluster, input_id(infobase), auth, allow_plain=allow_plain)
    row.pop("descr", None)
    row["settings"] = {
        key: values[row[key]]
        for key, values in _SWITCHES.items()
        if row.get(key) in values
        and (key != "license-distribution" or row["data-version"] is not None)
    }
    return row


_SWITCHES = {
    "sessions-deny": {"on": True, "off": False},
    "scheduled-jobs-deny": {"on": True, "off": False},
    "license-distribution": {"allow": True, "deny": False},
}


def _property_diff(row, desired):
    if any(
        key in desired and row.get(key) not in values
        for key, values in _SWITCHES.items()
    ):
        raise _Invalid("RAC_UNSUPPORTED: missing or unknown infobase switch")
    return _diff(row, desired)


def _detail(client, cluster, infobase, auth, *, allow_plain, private_plain=False):
    row = _one(
        client,
        [
            "infobase",
            "info",
            _cluster(cluster),
            "--infobase=" + _id(infobase),
            *client.auth(auth),
        ],
        "infobase",
        infobase,
        allow_plain=allow_plain,
    )
    _check_scope([row], _cluster(cluster))
    _version_guard(row, row["data-version"], {})
    if private_plain and row["data-version"] is None:
        return row  # Never project a plain write snapshot or publish the raw row.
    return _pick(
        [row],
        "infobase name dbms db-server db-name db-user db-schema sessions-deny scheduled-jobs-deny license-distribution descr data-version",
    )[0]


def _verification_schedule(delays):
    if delays is None:
        return (0, 1, 3)
    if (
        not isinstance(delays, list)
        or len(delays) > 10
        or any(type(d) is not int or not 1 <= d <= 60 for d in delays)
        or sum(delays) > 300
    ):
        raise InvocationError(
            "VERIFY_DELAYS: use up to 10 integer waits of 1..60 seconds, total at most 300"
        )
    return (0, *delays)


def _write_once(client, args):
    """Only an uncertain outcome may be reconciled by subsequent reads."""
    try:
        return client.run(args), {}
    except _Failed as exc:
        code = str(exc).partition(":")[0]
        if code == "RAC_STDERR" and args[:2] == ["infobase", "create"]:
            # The discarded stdout may have pinned a different registration UUID.
            raise _unconfirmed(
                "Create response not trusted; inspect registration and physical DB",
                {"write_error": code},
            ) from None
        if is_refusal(exc):
            raise _Failed(
                code
                + ": RAC rejected the request; inspect registration before retrying"
            ) from None
        if code not in WRITE_ERRORS:
            code = "RAC_FAILED"
        return None, {"reconciled_after_error": True, "write_error": code}


def _unconfirmed(message, status):
    if "write_error" in status:
        message += "; write error: " + status["write_error"]
    return _Failed("RAC_UNCONFIRMED: " + message)


def _comparable(row):
    return {
        k: v.casefold() if k in ("dbms", "db-server") else v
        for k, v in row.items()
        if k != "data-version"
    }


class _RegistrationDiff(dict):
    """Keep the resolved target separate from native RAC option deltas."""

    def __init__(self, changes, cluster, row):
        super().__init__(changes)
        self.target = {
            "cluster": _id(cluster),
            "name": row["name"],
            "infobase": row["infobase"],
        }


def _plain_update(client, cluster, uid, auth, row, desired, test):
    changes = _property_diff(row, desired)
    if not changes:
        return {}
    flags = [_cluster(cluster), "--infobase=" + _id(uid), *client.auth(auth)]
    result = updates.plain_update(
        client, "infobase", cluster, flags, [], row, changes, test
    )
    return _RegistrationDiff(result, cluster, row)


def _registration_diff(row, desired, test):
    changes = _property_diff(row, desired)
    if changes and row.get("data-version") is None:
        if not test:
            raise _Invalid(
                "RAC_VERSION_REQUIRED: refusing an unversioned infobase update"
            )
        changes["plan_only"] = True
    return changes


def _confirmed_properties(before, after, desired):
    # A missing field or changed binding makes attribution unsafe. Only accept
    # a subset of the requested transitions with the other fields unchanged.
    matched = {
        key: value
        for key, value in desired.items()
        if after.get(key) == value and before[key] != value
    }
    if _comparable(after) != _comparable({**before, **matched}):
        return {}
    result = {}
    for key, value in matched.items():
        if key == "descr":
            result[key] = {"changed": True}
        elif (
            key in _SWITCHES
            and value in _SWITCHES[key]
            and before[key] in _SWITCHES[key]
        ):
            result[key.replace("-", "_")] = {"old": before[key], "new": value}
    return result


def _update_once(client, args, read, before, desired):
    try:
        reply, status = _write_once(client, args)
    except VersionConflict as conflict:
        try:
            read()
        except (_Failed, _Invalid):
            raise conflict from None
        raise

    # Verify both the requested changes and every other observable field.
    try:
        after = read()
    except (_Failed, _Invalid):
        after = None
    if after is not None:
        if _comparable(after) == _comparable({**before, **desired}):
            return status
        if isinstance(reply, str) and not reply.strip():
            partial = _confirmed_properties(before, after, desired)
            if partial:
                cluster = _id(args[2].removeprefix("--cluster="))
                partial["target"] = {
                    "cluster": cluster,
                    "name": before["name"],
                    "infobase": before["infobase"],
                }
                raise PartialChangeError(
                    "RAC_UNCONFIRMED: only some infobase properties verified", partial
                )
    raise _unconfirmed(
        "Update not confirmed; inspect registration and settings", status
    )


def infobase_present(
    client,
    name,
    cluster,
    db_server,
    db_name,
    db_credential=None,
    create_database=False,
    locale="ru_RU",
    scheduled_jobs_deny=None,
    sessions_deny=None,
    descr=None,
    auth=None,
    test=True,
    license_distribution=None,
    verify_delays=None,
    dbms="PostgreSQL",
    write_policy="auto",
):
    """Register an IB or create its database explicitly. Never repoint an existing IB."""
    _policy(write_policy, test)
    _test(create_database)
    schedule = _verification_schedule(verify_delays)
    _text(name)
    _text(locale)
    if dbms not in ("PostgreSQL", "MSSQLServer"):
        raise InvocationError("IB_DBMS: expected PostgreSQL or MSSQLServer")
    if dbms == "MSSQLServer":
        if db_credential is None:
            raise InvocationError("MSSQL_AUTH: supply a SQL login via db_credential")
        if not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,128}", _text(db_name)
        ) or db_name.casefold() in {
            "master",
            "model",
            "msdb",
            "tempdb",
        }:
            raise InvocationError(
                "MSSQL_DATABASE: expected a non-system database identifier"
            )
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", _text(db_server)):
            raise InvocationError(
                "MSSQL_SERVER: expected a host name or IPv4, not a connection string"
            )
    fixed = {
        "name": name,
        "dbms": dbms,
        "db-server": _text(db_server),
        "db-name": _text(db_name),
    }
    desired = _properties(
        scheduled_jobs_deny, sessions_deny, license_distribution, descr
    )
    _reference(auth)
    _reference(db_credential)
    flags = [_cluster(cluster), *client.auth(auth)]
    db_login = []
    if db_credential is not None:
        fixed["db-user"] = client.entry(db_credential)[0]

    def read(uid, *, allow_plain=True):
        row = _detail(
            client,
            cluster,
            uid,
            auth,
            allow_plain=allow_plain,
            private_plain=write_policy == "auto",
        )
        if _diff(_comparable(row), _comparable(fixed)):
            raise _Invalid("Refusing to repoint existing infobase")
        return row

    entries = infobases(client, cluster, auth)
    entry = _named(entries, name)
    if entry:
        uid = entry["infobase"]
        row = read(uid)
        if write_policy == "auto" and row["data-version"] is None:
            return _plain_update(client, cluster, uid, auth, row, desired, test)
        changes = _registration_diff(row, desired, test)
        if changes and not test:
            args = [
                "infobase",
                "update",
                *flags,
                "--infobase=" + uid,
                _version(row.get("data-version")),
            ]
            args += _options({k: desired[k] for k in changes})
            changes.update(
                _update_once(
                    client, args, lambda: read(uid, allow_plain=False), row, desired
                )
            )
        return _RegistrationDiff(changes, cluster, row) if changes else {}
    if dbms == "MSSQLServer" and sessions_deny is not None:
        raise _Invalid(
            "IB_SESSIONS: sessions_deny on MSSQLServer creation is not qualified; no registration attempted"
        )
    if db_credential is not None:
        user, password = client.credentials(db_credential)
        if user != fixed["db-user"]:
            raise _Invalid("RAC_IDENTITY_CONFLICT: database credential user changed")
        db_login = ["--db-pwd=" + password]
    changes = {
        "created": name,
        "create_database": create_database,
        "target": {
            "cluster": _id(cluster),
            "name": name,
            "dbms": dbms,
            "db-server": db_server,
            "db-name": db_name,
        },
        "settings": {
            key: _SWITCHES[key][value]
            for key, value in desired.items()
            if key in _SWITCHES
        },
    }
    if "descr" in desired:
        changes["descr"] = {"changed": True}
    if test:
        return changes
    args = [
        "infobase",
        "create",
        *flags,
        *_options(fixed),
        *db_login,
        "--locale=" + locale,
        *_options(desired),
    ]
    if create_database:
        args.append("--create-database")
    before = _registrations(entries)
    created = None
    response, status = _write_once(client, args)
    changes.update(status)
    if not status:
        try:
            created = _created_id(response, "infobase")
        except _Invalid:
            raise _Failed(
                "RAC_UNCONFIRMED: invalid create response; inspect registration and physical DB"
            ) from None
        if created is None:
            changes["reconciled_without_uuid"] = True
    acknowledged = created
    for attempt, delay in enumerate(schedule, 1):
        if delay:
            time.sleep(delay)
        try:
            entries = infobases(client, cluster, auth)
            item = _named(entries, name)
        except _Failed:
            continue
        except _Invalid:
            break
        observed = _registrations(entries)
        if not item and observed == before:
            continue
        # Losing the create reply must not allow a later same-name replacement.
        if item and created is None:
            created = item["infobase"]
        if (
            not item
            or item["infobase"] != created
            or created in before
            or observed != {**before, created: name}
        ):
            raise _Failed(
                "RAC_IDENTITY_CONFLICT: unexpected registrations after create; inspect registration and physical DB"
            )
        try:
            row = read(created)
            if not _diff(row, desired):
                return dict(changes, infobase=created)
        except _Failed:
            continue
        except _Invalid:
            break
        if attempt == len(schedule) and acknowledged == created:
            raise PartialChangeError(
                "RAC_UNCONFIRMED: registration verified; inspect settings and physical DB",
                {
                    "created": name,
                    "infobase": created,
                    "target": {
                        "cluster": _id(cluster),
                        "name": name,
                        "infobase": created,
                    },
                },
            )
    raise _unconfirmed(
        "Unconfirmed create; inspect registration and physical DB before another apply",
        status,
    )


def _positive_number(value):
    return bool(value and value.isascii() and value.isdecimal() and value.strip("0"))


def _legacy_ras_idle(client, flags, row):
    """8.5.1.1423 retains one idle local RAS connection without a session."""
    if (
        row.get("application") != "RAS"
        or row.get("session-number") != "0"
        or not _positive_number(row.get("conn-id"))
        or not row.get("host")
        or not row.get("connected-at")
        or "session" in row
        or "session-id" in row
        or client.run(["agent", "version"]).strip() != "8.5.1.1423"
    ):
        return False
    pid = _id(row["process"])
    procs, _ = _rows(
        client.run(["process", "info", *flags, "--process=" + pid]), "process"
    )
    _check_scope(procs, flags[0])
    if len(procs) != 1:
        return False
    proc = procs[0]
    if (
        proc["process"] != pid
        or proc.get("running") != "yes"
        or proc.get("turned-on") != "yes"
        or proc.get("host", "").casefold() != row["host"].casefold()
    ):
        return False
    details, _ = _rows(
        client.run(["connection", "info", *flags, "--connection=" + row["connection"]]),
        "connection",
    )
    return details == [row]


def _check_idle(client, flags, uid):
    """Only a matched administration channel and idle scheduler are exempt."""

    def inventory(kind):
        data, _ = _rows(client.run([kind, "list", *flags, "--infobase=" + uid]), kind)
        _check_scope(data, flags[0])
        if any(_id(row.get("infobase")) != uid for row in data):
            raise _Invalid("IB_SCOPE: activity belongs to another database")
        return data

    blocked = (
        "IB_BUSY: active or unidentified sessions or connections; no automatic drain"
    )
    sessions = inventory("session")
    if len(sessions) > 1:
        raise _Invalid(blocked)
    expected = None
    for row in sessions:
        if (
            row.get("app-id") != "RAS"
            or row.get("application", "RAS") != "RAS"
            or row.get("user-name") != ""
            or row.get("blocked-by-dbms") != "0"
            or row.get("blocked-by-ls") != "0"
            or not _positive_number(row.get("session-id"))
            or row.get("session-number", row["session-id"]) != row["session-id"]
        ):
            raise _Invalid(blocked)
        expected = row
    connections = inventory("connection")
    for row in connections:
        pid = _id(row.get("process"))
        if (
            row.get("blocked-by-ls") != "0"
            or ("app-id" in row and row["app-id"] != row.get("application"))
            or row.get("blocked-by-dbms", "0") != "0"
            or row.get("user-name", "") != ""
        ):
            raise _Invalid(blocked)
        if (
            row.get("application") == "JobScheduler"
            and row.get("conn-id") == row.get("session-number") == "0"
            and "session" not in row
            and "session-id" not in row
        ):
            continue
        if (
            not sessions
            and len(connections) == 1
            and _legacy_ras_idle(client, flags, row)
        ):
            if inventory("session") or inventory("connection") != connections:
                raise _Invalid(blocked)
            continue
        if (
            expected is None
            or row.get("application") != "RAS"
            or not _positive_number(row.get("conn-id"))
            or row["connection"] != _id(expected.get("connection"))
            or pid != _id(expected.get("process"))
            or row.get("session-number") != expected["session-id"]
            or ("session" in row and row["session"].lower() != expected["session"])
            or ("session-id" in row and row["session-id"] != expected["session-id"])
            or ("conn-id" in expected and expected["conn-id"] != row["conn-id"])
        ):
            raise _Invalid(blocked)
        expected = None
    if expected is not None:
        raise _Invalid(blocked)


def infobase_absent(client, name, cluster, infobase, auth=None, test=True):
    """Unregister only by matching exact name and UUID. No database destruction."""
    _test(test)
    _text(name)
    uid = input_id(infobase)
    entries = infobases(client, cluster, auth)
    item = _named(entries, name)
    if not item and not any(r["infobase"] == uid for r in entries):
        return {}
    if not item or item["infobase"] != uid:
        raise _Invalid("Refusing mismatched registration")
    flags = [_cluster(cluster), *client.auth(auth)]
    _check_idle(client, flags, uid)
    if not test:
        expected = _registrations(entries)
        if _registrations(infobases(client, cluster, auth)) != expected:
            raise _Invalid("IB_CHANGED: registration changed during preflight")
        _, status = _write_once(
            client,
            [
                "infobase",
                "drop",
                _cluster(cluster),
                "--infobase=" + uid,
                *client.auth(auth),
            ],
        )
        del expected[uid]
        try:
            remaining = _registrations(infobases(client, cluster, auth))
        except (_Invalid, _Failed):
            remaining = None
        if remaining != expected:
            raise _unconfirmed(
                "Unregistration not confirmed; inspect registrations", status
            )
    return {"unregistered": uid, **({} if test else status)}


def _properties(scheduled_jobs_deny, sessions_deny, license_distribution, descr):
    desired = {}
    for key, value in [
        ("scheduled-jobs-deny", scheduled_jobs_deny),
        ("sessions-deny", sessions_deny),
    ]:
        if value is not None:
            desired[key] = "on" if _test(value) else "off"
    if license_distribution is not None:
        desired["license-distribution"] = (
            "allow" if _test(license_distribution) else "deny"
        )
    if descr is not None:
        desired["descr"] = _text(descr, True)
    return desired


def lookup(client, cluster, name, auth=None):
    _text(name)
    return _named(infobases(client, cluster, auth), name)


def update(
    client,
    name,
    cluster,
    auth=None,
    scheduled_jobs_deny=None,
    sessions_deny=None,
    license_distribution=None,
    descr=None,
    infobase=None,
    test=True,
    expected_data_version=None,
    write_policy="auto",
):
    _policy(write_policy, test)
    desired = _properties(
        scheduled_jobs_deny, sessions_deny, license_distribution, descr
    )
    if not desired:
        raise InvocationError("INPUT_INVALID: specify at least one infobase property")
    if infobase is not None:
        infobase = input_id(infobase)
    try:
        _version_guard({}, expected_data_version, {})
    except _Invalid:
        raise InvocationError(
            "VERSION_INVALID: expected a hexadecimal data_version string"
        ) from None
    entry = lookup(client, cluster, name, auth)
    if not entry:
        raise _Invalid(
            "RAC_NOT_FOUND: registration does not exist; managed never creates"
        )
    uid = entry["infobase"]
    if infobase is not None and infobase != uid:
        raise _Invalid("RAC_IDENTITY_CONFLICT: different registration")

    def read(*, allow_plain=False):
        row = _detail(
            client,
            cluster,
            uid,
            auth,
            allow_plain=allow_plain,
            private_plain=write_policy == "auto",
        )
        if row.get("name") != name:
            raise _Invalid("RAC_IDENTITY_CONFLICT: infobase was renamed")
        return row

    row = read(allow_plain=expected_data_version is None)
    if (
        write_policy == "auto"
        and row["data-version"] is None
        and expected_data_version is None
    ):
        return _plain_update(client, cluster, uid, auth, row, desired, test)
    changes = _registration_diff(row, desired, test)
    _version_guard(row, expected_data_version, changes)
    if changes and not test:
        args = [
            "infobase",
            "update",
            _cluster(cluster),
            "--infobase=" + uid,
            *client.auth(auth),
            _version(row["data-version"]),
        ]
        args += _options({k: desired[k] for k in changes})
        changes.update(_update_once(client, args, read, row, desired))
    return _RegistrationDiff(changes, cluster, row) if changes else {}
