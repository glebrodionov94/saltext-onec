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


def _project(mode, record):
    return {
        key.replace("-", "_"): convert(record[key])
        for key, convert in _FIELDS[mode].items()
        if key in record
    }


def _multiple(text, mode, required):
    # Service managers, lock owners and licence consumers may legitimately repeat.
    for record in _blocks(text):
        if not required.issubset(record) or "data-version" in record:
            raise SettingsError("RAC_PARSE: incomplete runtime record")
        item = _project(mode, record)
        if mode == "service" and "type" not in item:
            item["name"] = _text(record.get("name"))
        yield item


class Runtime:
    def __init__(self, opts, pillar, cluster, auth, profile):
        self.client = RacClient(opts, pillar, profile)
        self.flags = ["--cluster=" + _target(cluster), *self.client.auth(auth)]

    def inventory(self, mode, **filters):
        selected = {k: _target(v) for k, v in filters.items() if v is not None}
        args = [mode, "list", *self.flags, *(f"--{k}={v}" for k, v in selected.items())]
        text = self.client.run(args)
        if mode == "service":
            return list(_multiple(text, mode, {"manager", "main-only"}))
        if mode == "lock":
            result = list(
                _multiple(text, mode, {"connection", "session", "object", "locked"})
            )
        else:
            records, _ = rows(text, mode)
            result = [_project(mode, row) for row in records]
        for item in result:
            for key, value in selected.items():
                if (mode == "connection" or key in item) and item.get(key) != value:
                    raise SettingsError("RAC_PARSE: filter mismatch")
        return result

    def info(self, mode, uid):
        uid = _target(uid)
        args = [mode, "info", *self.flags, f"--{mode}={uid}"]
        records, _ = rows(self.client.run(args), mode)
        if len(records) != 1 or records[0][mode] != uid:
            raise SettingsError("RAC_PARSE: expected exactly the requested object")
        return _project(mode, records[0])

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
        result = list(_multiple(text, "license", {source}))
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
        ):
            raise SettingsError("Unverified or protected connection")
        detail = self.info("connection", cid)
        for field in (
            "process",
            "infobase",
            "application",
            "session_number",
            "session",
            "conn_id",
            "connected_at",
        ):
            if detail.get(field) != current.get(field):
                raise SettingsError("Connection identity changed")
        try:
            self.client.run(
                [
                    "connection",
                    "disconnect",
                    *self.flags,
                    "--process=" + pid,
                    "--connection=" + cid,
                ]
            )
        except CommandError:
            # Do not retry an uncertain write. Report the error even on concurrent exit.
            find()
            raise
        if find() is not None:
            raise CommandError("RAC_UNCONFIRMED: connection still present")
        return True
