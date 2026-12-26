"""Internal RAC rules operations; client is bound by the caller."""

import re

from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import created_id as _created_id
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import VersionConflict
from saltext.onec.utils.validation import _test, _text

from .common import (
    _cluster,
    _options,
    _snapshot,
    _version,
)

_RULE_DEFAULT = {
    "object-variant": "connection",
    "infobase-name": "",
    "application-ext": "",
    "priority": "0",
}

_LEGACY_FIELDS = (
    "rule",
    "object-type",
    "infobase-name",
    "rule-type",
    "application-ext",
    "priority",
)


def _legacy_rule(row, flags, position):
    # A legacy object-type is not a modern object-variant or a service ID.
    if (
        not all(key in row for key in _LEGACY_FIELDS)
        or row.keys()
        & {
            "object-variant",
            "service",
            "active",
            "id",
            "uuid",
            "infobase",
            "process",
            "session",
            "connection",
            "manager",
            "setting",
            "storage",
        }
        or any(key.endswith(("-id", "-uuid")) for key in row)
    ):
        raise _Invalid("Unexpected legacy rule format")
    for key in ("cluster", "server"):
        if key in row and f"--{key}={_id(row[key])}" not in flags:
            raise _Invalid("RULE_CONFLICT: unexpected rule scope")
    if "position" in row and row["position"] != str(position):
        raise _Invalid("RULE_CONFLICT: unexpected rule position")
    _text(row["object-type"], True)
    _validate_fields(row)
    return {key: row[key] for key in _LEGACY_FIELDS}


def _validate_fields(spec):
    if spec.get("rule-type") not in ("always", "auto", "never"):
        raise _Invalid("Missing or invalid rule-type")
    if not re.fullmatch("[0-9]{1,9}", str(spec["priority"])):
        raise _Invalid("Invalid priority")
    for key in ("infobase-name", "application-ext"):
        _text(spec[key], True)


def _rule(data):
    if not isinstance(data, dict) or set(data) - set(_RULE_DEFAULT) - {
        "rule-type",
        "service",
    }:
        raise _Invalid("Unexpected rule fields")
    spec = {**_RULE_DEFAULT, **data}
    _validate_fields(spec)
    if spec["object-variant"] == "service":
        _text(spec.get("service"))
    elif spec["object-variant"] != "connection" or "service" in spec:
        raise _Invalid("Unexpected object-variant or service")
    spec["priority"] = str(int(spec["priority"]))
    return spec


def _spec(row):
    return {k: v for k, v in row.items() if k not in ("rule", "active")}


def _fetch_rules(client, flags, *, allow_plain=False):
    rows, v = _snapshot(
        client, ["rule", "list", *flags], "rule", "trailer", allow_plain=allow_plain
    )
    if not allow_plain:
        _version(v)
    elif v is None and any("object-type" in row for row in rows):
        return [_legacy_rule(row, flags, i) for i, row in enumerate(rows)], None
    result = []
    for row in rows:
        if not set(_RULE_DEFAULT) <= set(row) or row.get("active") not in ("yes", "no"):
            raise _Invalid("Unexpected rule format")
        spec = _spec(row)
        if spec["object-variant"] == "connection" and spec.get("service") == "-1":
            del spec["service"]
        result.append(dict(_rule(spec), rule=row["rule"], active=row["active"]))
    return result, v


def rules(client, cluster, server, auth=None):
    """List rules in RAC order (position 0 first)."""
    return _fetch_rules(
        client,
        [_cluster(cluster), "--server=" + _id(server), *client.auth(auth)],
        allow_plain=True,
    )[0]


def _ambiguous_copies(rows, want):
    statuses = {frozenset(spec.items()): set() for spec in want}
    for row in rows:
        key = frozenset(_spec(row).items())
        if key in statuses:
            statuses[key].add(row.get("active"))
    return any(len(values) > 1 for values in statuses.values())


def _plan(rows, want, prune):
    if prune and _ambiguous_copies(rows, want):
        raise _Invalid("Ambiguous active and pending copies of a desired rule")
    pool = list(rows)
    steps = []
    for pos, spec in enumerate(want):
        idx = next((i for i, row in enumerate(pool) if _spec(row) == spec), None)
        if idx is None:
            steps.append(("insert", pos, None))
        else:
            item = pool.pop(idx)
            if idx:
                steps.append(("move", pos, item["rule"]))
    if pool and not prune:
        raise _Invalid("Refusing to delete unmanaged rules without prune=True")
    for i in reversed(range(len(pool))):
        steps.append(("remove", len(want) + i, pool[i]["rule"]))
    return steps


def rules_managed(client, cluster, server, desired, prune=False, auth=None, test=True):
    """Reconcile ordered rules, without applying cluster-wide changes implicitly."""
    _test(test)
    _test(prune)
    if not isinstance(desired, list):
        raise _Invalid("Expected ordered list")
    want = [_rule(d) for d in desired]
    if any(x in want[:i] for i, x in enumerate(want)):
        raise _Invalid("Duplicate desired rules")
    flags = [_cluster(cluster), "--server=" + _id(server), *client.auth(auth)]
    rows, v = _fetch_rules(client, flags)
    steps = _plan(rows, want, prune)
    if not steps:
        return {}
    changes = {
        "old": [_spec(r) for r in rows],
        "new": want,
        "operations": [list(x) for x in steps],
    }
    if test:
        return changes
    for verified, (action, pos, uid) in enumerate(steps):
        expected = [(_spec(row), row["rule"]) for row in rows]
        opts = [*flags, _version(v)]
        progress = f"{verified} of {len(steps)} steps verified"
        warning = f"{progress}; possible partial change; re-read before retrying"
        if action == "remove":
            # Readback verifies order and UUIDs, but activation can change independently.
            if verified and _ambiguous_copies(rows, want):
                raise _Failed(
                    f"RULE_CONFLICT: Ambiguous active and pending copies; {warning}"
                )
            if expected.pop(pos)[1] != uid:
                raise _Failed("Rule order conflict")
            args = ["rule", "remove", *opts, "--rule=" + uid]
        else:
            opts.append("--position=" + str(pos))
            if action == "move":
                index = next(i for i, row in enumerate(rows) if row["rule"] == uid)
                expected.insert(pos, expected.pop(index))
                # RAC 8.5 resets omitted priority to zero on position changes.
                args = [
                    "rule",
                    "update",
                    *opts,
                    "--rule=" + uid,
                    "--priority=" + want[pos]["priority"],
                ]
            else:
                expected.insert(pos, (want[pos], None))
                args = [
                    "rule",
                    "insert",
                    *opts,
                    *_options({k: v for k, v in want[pos].items() if v}),
                ]
        unconfirmed = f"RULE_UNCONFIRMED: {warning}"
        try:
            reply = client.run(args)
        except VersionConflict:
            if not verified:
                raise
            raise VersionConflict(
                f"RAC_VERSION_CONFLICT: {progress}; re-read rules before retrying"
            ) from None
        except _Invalid as exc:
            if not verified:
                raise
            if str(exc).partition(":")[0] == "RAC_ACCESS_DENIED":
                raise _Invalid(f"RAC_ACCESS_DENIED: {warning}") from None
            raise _Invalid(unconfirmed) from None
        except _Failed as exc:
            code = str(exc).partition(":")[0]
            # A matching concurrent change cannot confirm an explicitly rejected edit.
            if code in {
                "RAC_AUTH",
                "RAC_AUTH_AGENT",
                "RAC_AUTH_CLUSTER",
                "RAC_ACCESS_DENIED",
                "RAC_CONFLICT",
                "RAC_LICENSE_REQUIRED",
                "RAC_NOT_FOUND",
                "RAC_UNSUPPORTED",
                "RAC_VERSION_REQUIRED",
                "RAC_SERVICE_CONNECTION",
            }:
                detail = warning if verified else "RAC rejected the rule change"
                raise _Failed(f"{code}: {detail}") from None
            if action == "insert" and code == "RAC_STDERR":
                raise _Failed(f"{unconfirmed}; write error: RAC_STDERR") from None
            reply = None
            changes["reconciled_after_error"] = True
        try:
            rows, v = _fetch_rules(client, flags)
            if action == "insert" and reply:
                expected[pos] = (want[pos], _created_id(reply, "rule"))
        except (_Failed, _Invalid) as exc:
            if verified and str(exc).partition(":")[0] == "RAC_ACCESS_DENIED":
                raise _Failed(f"RAC_ACCESS_DENIED: {warning}") from None
            raise _Failed(unconfirmed) from None
        if len(rows) != len(expected) or any(
            _spec(r) != spec or (rid and rid != r["rule"])
            for r, (spec, rid) in zip(rows, expected)
        ):
            raise _Failed(unconfirmed)
    if [_spec(r) for r in rows] != want:
        raise _Failed("Rule list not confirmed")
    return changes


def apply_rules(client, cluster, confirm, mode="partial", auth=None):
    """Explicit cluster-wide activation, including pending rules on other servers."""
    if _id(cluster) != confirm or mode not in ("partial", "full"):
        raise _Invalid("Confirm cluster UUID and mode")
    client.run(["rule", "apply", _cluster(cluster), "--" + mode, *client.auth(auth)])
    return {"submitted": mode}
