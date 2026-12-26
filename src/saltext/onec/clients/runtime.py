"""Cluster-bound runtime queries. Only explicitly typed fields leave this module."""

import math
import re

from saltext.onec.clients.rac import RacClient
from saltext.onec.utils.parser import _blocks, reference_id, rows
from saltext.onec.utils.parser import canonical_id as _target
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _text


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
    if (
        "session-id" in record
        and "session-number" in record
        and _integer(record["session-id"]) != _integer(record["session-number"])
    ):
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
        self.client = RacClient(opts, pillar, profile)
        self.cluster = _target(cluster)
        self.flags = ["--cluster=" + self.cluster, *self.client.auth(auth)]

    def inventory(self, mode, **filters):
        if (
            not isinstance(mode, str)
            or mode not in _FILTERS
            or filters.keys() - _FILTERS[mode]
        ):
            raise SettingsError("Invalid runtime inventory or filter")
        selected = {k: _target(v) for k, v in filters.items() if v is not None}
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
                if (mode == "connection" or key in item) and item.get(key) != value:
                    raise SettingsError("RAC_PARSE: filter mismatch")
        return result

    def info(self, mode, uid):
        if mode not in ("connection", "process", "manager"):
            raise SettingsError("Invalid runtime detail mode")
        uid = _target(uid)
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
            raise SettingsError("Invalid license source or filter")
        if owner is not None and parent is not None:
            raise SettingsError("Use either one owner or a list filter")
        args = [source, "list" if owner is None else "info", *self.flags]
        if owner is not None:
            owner = _target(owner)
            args.append(f"--{source}={owner}")
        if parent is not None:
            parent = _target(parent)
            args.append(f"--{scope}={parent}")
        text = self.client.run([*args, "--licenses"])
        result = list(_multiple(text, "license", {source}, self.cluster))
        if parent is not None and any(
            row.get(scope, parent) != parent for row in result
        ):
            raise SettingsError("RAC_PARSE: license scope mismatch")
        if owner is not None and any(row[source] != owner for row in result):
            raise SettingsError("RAC_PARSE: license owner mismatch")
        return result

    def disconnect(self, process, connection, infobase, confirm):
        pid, cid, ib = _target(process), _target(connection), _target(infobase)
        if confirm != cid:
            raise SettingsError("Confirm connection UUID")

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
