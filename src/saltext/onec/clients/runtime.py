"""Cluster-bound runtime queries. Only explicitly typed fields leave this module."""

import math
import re
from functools import cached_property

from saltext.onec.clients.rac import RacClient
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.parser import _blocks, reference_id, rows
from saltext.onec.utils.parser import canonical_id as _target
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _text, input_id


def confirmed_id(value, confirm):
    uid = input_id(value)
    if input_id(confirm) != uid:
        raise InvocationError("CONFIRM_REQUIRED: repeat the target UUID")
    return uid


def _boolean(value):
    if value not in ("yes", "no", "1", "0"):
        raise SettingsError("RAC_PARSE: invalid flag")
    return value in ("yes", "1")


def _integer(value):
    if not re.fullmatch(r"[0-9]{1,20}", value):
        raise SettingsError("RAC_PARSE: invalid counter")
    return int(value)


def _average(value):
    if not re.fullmatch(r"[0-9]+(?:[.,][0-9]+)?", value):
        raise SettingsError("RAC_PARSE: invalid average")
    number = float(value.replace(",", "."))
    if not math.isfinite(number):
        raise SettingsError("RAC_PARSE: invalid average")
    return number


def _optional_id(value):
    return reference_id(value) if value else None


_FILTERS = {
    "manager": set(),
    "service": set(),
    "process": {"server"},
    "connection": {"process", "infobase"},
    "lock": {"session", "connection", "infobase"},
}

_FIELDS = {
    "service": {
        "type": _integer,
        "main-only": _boolean,
        "descr": str,
        "manager": _optional_id,
    },
    "lock": {
        "connection": reference_id,
        "session": reference_id,
        "object": reference_id,
        "infobase": reference_id,
        "locked": str,
        "descr": str,
    },
    "license": {
        "process": reference_id,
        "session": reference_id,
        "infobase": reference_id,
        "server": reference_id,
        "license-type": str,
        "license-quantity": _integer,
        "issued-by-server": _boolean,
        "license-issued-by-server": _boolean,
    },
    "manager": {
        "manager": _target,
        "pid": _integer,
        "host": str,
        "port": _integer,
        "using": str,
        "descr": str,
    },
    "connection": {
        "connection": _target,
        "process": _optional_id,
        "infobase": _optional_id,
        "session": _optional_id,
        "conn-id": _integer,
        "host": str,
        "application": str,
        "connected-at": str,
        "session-number": _integer,
    },
    "process": {
        "process": _target,
        "server": reference_id,
        "host": str,
        "port": _integer,
        "pid": _integer,
        "turned-on": _boolean,
        "running": _boolean,
        "started-at": str,
        "use": str,
        "available-performance": _integer,
        "capacity": _integer,
        "connections": _integer,
        "memory-size": _integer,
        "memory-excess-time": _integer,
        "selection-size": _integer,
        "avg-call-time": _average,
        "avg-db-call-time": _average,
        "avg-lock-call-time": _average,
        "avg-server-call-time": _average,
        "avg-threads": _average,
        "reserve": _boolean,
    },
}


def _check_activity(record):
    # Neither secondary field can stand in for the mode's required identity.
    if (
        "app-id" in record
        and "application" in record
        and record["app-id"] != record["application"]
    ):
        raise SettingsError("RAC_PARSE: contradictory application")
    # Compare numbers without rewriting the session's textual ID.
    numbers = {
        _integer(record[k]) for k in ("session-id", "session-number") if k in record
    }
    if len(numbers) > 1:
        raise SettingsError("RAC_PARSE: contradictory session number")


def _project(mode, record, cluster):
    if mode == "connection":
        _check_activity(record)
    if "cluster" in record and _target(record["cluster"]) != cluster:
        raise SettingsError("RAC_PARSE: unexpected cluster")
    return {
        key.replace("-", "_"): convert(record[key])
        for key, convert in _FIELDS[mode].items()
        if key in record
    }


def _multiple(text, mode, required, cluster):
    # Service managers, lock owners and licence consumers may legitimately repeat.
    for record in _blocks(text):
        if not required.issubset(record) or "data-version" in record:
            raise SettingsError("RAC_PARSE: incomplete runtime record")
        item = _project(mode, record, cluster)
        if mode == "service" and "type" not in item:
            item["name"] = _text(record.get("name"))
        yield item


def _diagnostic(error):
    code = str(error).partition(":")[0]
    if code in {
        "RAC_ACCESS_DENIED",
        "RAC_AUTH",
        "RAC_AUTH_AGENT",
        "RAC_AUTH_CLUSTER",
        "RAC_CONFLICT",
        "RAC_DECODE",
        "RAC_IO",
        "RAC_LICENSE_REQUIRED",
        "RAC_NOT_FOUND",
        "RAC_OUTPUT_LIMIT",
        "RAC_PARSE",
        "RAC_SERVICE_CONNECTION",
        "RAC_SIGNAL",
        "RAC_STDERR",
        "RAC_TIMEOUT",
        "RAC_UNSUPPORTED",
        "RAC_VERSION_CONFLICT",
        "RAS_UNAVAILABLE",
        "TOOL_MISSING",
    }:
        return code
    return "RAC_FAILED"


def _remove_and_verify(client, args, lookup):
    # Absence alone does not distinguish our write from a concurrent exit.
    failure = None
    try:
        client.run(args)
    except SettingsError as exc:
        raise SettingsError(f"{_diagnostic(exc)}: runtime operation refused") from None
    except CommandError as exc:
        failure = _diagnostic(exc)
    try:
        remaining = lookup()
    except (SettingsError, CommandError) as exc:
        write = f"write failed ({failure}); " if failure else ""
        raise CommandError(
            f"RAC_UNCONFIRMED: {write}runtime readback failed ({_diagnostic(exc)})"
        ) from None
    if failure:
        raise CommandError(
            f"{failure}: runtime command failed; inspect before retrying"
        )
    if remaining is not None:
        raise CommandError(f"RAC_UNCONFIRMED: {args[0]} still present")
    return True


class Runtime:
    def __init__(self, opts, pillar, cluster, auth, profile):
        self.cluster = input_id(cluster)
        self.client = RacClient(opts, pillar, profile)
        self._auth = auth

    @cached_property
    def flags(self):
        # Resolve credentials once, only after validating selectors.
        return ["--cluster=" + self.cluster, *self.client.auth(self._auth)]

    def inventory(self, mode, **filters):
        if (
            not isinstance(mode, str)
            or mode not in _FILTERS
            or filters.keys() - _FILTERS[mode]
        ):
            raise InvocationError("Invalid runtime inventory or filter")
        selected = {k: input_id(v) for k, v in filters.items() if v is not None}
        args = [mode, "list", *self.flags, *(f"--{k}={v}" for k, v in selected.items())]
        text = self.client.run(args)
        if mode == "service":
            return list(_multiple(text, mode, {"manager", "main-only"}, self.cluster))
        if mode == "lock":
            result = list(
                _multiple(
                    text,
                    mode,
                    {"connection", "session", "object", "locked"},
                    self.cluster,
                )
            )
        else:
            records, _ = rows(text, mode)
            result = [_project(mode, row, self.cluster) for row in records]
        for item in result:
            for key, value in selected.items():
                # Only these RAC-scoped parent fields may be absent.
                if key not in item and (mode, key) in {
                    ("process", "server"),
                    ("lock", "infobase"),
                }:
                    continue
                if item.get(key) != value:
                    raise SettingsError("RAC_PARSE: filter mismatch")
        return result

    def info(self, mode, uid):
        if mode not in ("connection", "process", "manager"):
            raise InvocationError("Invalid runtime detail mode")
        uid = input_id(uid)
        args = [mode, "info", *self.flags, f"--{mode}={uid}"]
        records, _ = rows(self.client.run(args), mode)
        if len(records) != 1 or records[0][mode] != uid:
            raise SettingsError("RAC_PARSE: expected exactly the requested object")
        return _project(mode, records[0], self.cluster)

    def licenses(self, source, process, server, session, infobase):
        if source == "process" and session is None and infobase is None:
            owner, scope, parent = process, "server", server
        elif source == "session" and process is None and server is None:
            owner, scope, parent = session, "infobase", infobase
        else:
            raise InvocationError("Invalid license source or filter")
        if owner is not None and parent is not None:
            raise InvocationError("Use either one owner or a list filter")
        scope_flags = []
        if owner is not None:
            owner = input_id(owner)
            scope_flags.append(f"--{source}={owner}")
        if parent is not None:
            parent = input_id(parent)
            scope_flags.append(f"--{scope}={parent}")
        args = [
            source,
            "list" if owner is None else "info",
            *self.flags,
            *scope_flags,
            "--licenses",
        ]
        text = self.client.run(args)
        result = list(_multiple(text, "license", {source}, self.cluster))
        # Only the selected owner is an identity; other UUIDs are references.
        for row in result:
            actual = _target(row[source])
            if owner is not None and actual != owner:
                raise SettingsError("RAC_PARSE: license owner mismatch")
            if parent is not None and scope in row and row[scope] != parent:
                raise SettingsError("RAC_PARSE: license scope mismatch")
        return result

    def disconnect(self, process, connection, infobase, confirm):
        pid, ib = input_id(process), input_id(infobase)
        cid = confirmed_id(connection, confirm)

        def find():
            # Unfiltered: a mismatching process or IB must not imply absence.
            records = self.inventory("connection")
            return next((row for row in records if row["connection"] == cid), None)

        current = find()
        if (
            not current
            or current.get("process") != pid
            or current.get("infobase") != ib
            or current.get("application") not in ("1CV8", "1CV8C", "WebClient")
            or not current.get("session_number")
            or current.get("conn_id") == 0
        ):
            raise SettingsError("Unverified or protected connection")
        if "session" in current:
            _target(current["session"])
        detail = self.info("connection", cid)
        # All projected connection fields identify the target. An explicit
        # unassigned reference is different from an omitted optional field.
        if detail != current:
            raise SettingsError("Connection identity changed")
        return _remove_and_verify(
            self.client,
            [
                "connection",
                "disconnect",
                *self.flags,
                "--process=" + pid,
                "--connection=" + cid,
            ],
            find,
        )
