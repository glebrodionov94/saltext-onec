"""Internal RAC rules operations; client is bound by the caller."""

import re
import sys

from saltext.onec.utils.errors import (
    InvocationError,
    PartialChangeError,
    diagnostic,
    is_refusal,
)
from saltext.onec.utils.parser import _blocks
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import created_id as _created_id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import VersionConflict, VersionFlagUnsupported
from saltext.onec.utils.validation import _test, _text, input_id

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


def _rule(data, *, plain=False):
    if not isinstance(data, dict) or set(data) - set(_RULE_DEFAULT) - {
        "rule-type",
        "object-type",
        "service",
    }:
        raise _Invalid("Unexpected rule fields")
    spec = {**_RULE_DEFAULT, **data}
    _validate_fields(spec)
    if plain:
        if (
            data.get("object-type") not in ("", "LicenseService")
            or "object-variant" in data
            or "service" in data
        ):
            raise _Invalid(
                "RULE_SELECTOR: unversioned edits require explicit object_type '' or LicenseService"
            )
        del spec["object-variant"]
    elif "object-type" in data:
        # RAC reports the wildcard as empty object-type, not a connection.
        if data["object-type"] != "" or "object-variant" in data or "service" in data:
            raise _Invalid("Unexpected object-type or mixed rule selector")
        del spec["object-variant"]
    elif spec["object-variant"] == "service":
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
    required = _RULE_DEFAULT.keys() - {"object-variant"}
    result = []
    for row in rows:
        if (
            not required <= row.keys()
            or row.keys().isdisjoint({"object-variant", "object-type"})
            or row.get("active") not in ("yes", "no")
        ):
            raise _Invalid("Unexpected rule format")
        spec = _spec(row)
        if spec.get("object-variant") == "connection" and spec.get("service") == "-1":
            del spec["service"]
        result.append(dict(_rule(spec), rule=row["rule"], active=row["active"]))
    return result, v


def rules(client, cluster, server, auth=None, *, allow_plain=True):
    """List rules in RAC order (position 0 first)."""
    return _fetch_rules(
        client,
        [_cluster(cluster), "--server=" + input_id(server), *client.auth(auth)],
        allow_plain=allow_plain,
    )[0]


def info(client, cluster, server, rule, auth=None):
    """Look up the requested UUID in the validated server inventory."""
    uid = input_id(rule)
    for row in rules(client, cluster, server, auth):
        if row["rule"] == uid:
            return row
    raise _Invalid("RAC_NOT_FOUND: rule not found on server")


def pending(client, cluster, server, auth=None):
    """Only a versioned inventory can establish that no rules are pending."""
    return [
        row
        for row in rules(client, cluster, server, auth, allow_plain=False)
        if row["active"] == "no"
    ]


def _plain_list(client, flags):
    """Strict write inventory. Read-only projections may ignore unknown fields; edits cannot."""
    raw, _ = _rows(client.run(["rule", "list", *flags]), "rule")
    allowed = {*_LEGACY_FIELDS, "cluster", "server", "position"}
    result = []
    seen = set()
    for pos, item in enumerate(raw):
        if item.keys() - allowed:
            raise _Invalid("RULE_SCHEMA: unknown fields in unversioned list")
        row = _legacy_rule(item, flags, pos)
        spec = _spec(row)
        if _rule(spec, plain=True) != spec:
            raise _Invalid("RULE_SCHEMA: noncanonical unversioned rule")
        identity = frozenset(spec.items())
        if identity in seen:
            raise _Invalid("RULE_CONFLICT: duplicate unversioned rule")
        seen.add(identity)
        result.append(row)
    return result


def start_edit(client, cluster, server, auth, allow_unversioned):
    """Negotiate once, never on a failed write or a later verification read."""
    if not _test(allow_unversioned):
        return None
    flags = [_cluster(cluster), "--server=" + input_id(server), *client.auth(auth)]
    try:
        data, version = _fetch_rules(client, flags)
    except VersionFlagUnsupported:
        build = client.run(["--version"]).strip()
        supported = build == "8.5.1.1423" or (
            sys.platform == "linux" and build == "8.3.27.1559"
        )
        if not supported or client.run(["agent", "version"]).strip() != build:
            raise _Invalid(
                "RULE_BUILD: unversioned edits require matching RAC and agent "
                "8.5.1.1423 or 8.3.27.1559 (Linux RAC only)"
            ) from None
        data, version = _plain_list(client, flags), None
    return flags, data, version


def _edit_inventory(client, cluster, server, auth, initial):
    if initial is not None:
        return initial
    flags = [_cluster(cluster), "--server=" + input_id(server), *client.auth(auth)]
    data, version = _fetch_rules(client, flags)
    return flags, data, version


def _failure_code(exc):
    if isinstance(exc, VersionConflict):
        return "RAC_VERSION_CONFLICT"
    return str(exc).partition(":")[0] if is_refusal(exc) else "RULE_UNCONFIRMED"


def _unchanged(client, flags, rows, progress):
    try:
        current = _plain_list(client, flags)
    except (_Invalid, _Failed) as exc:
        raise _Failed(
            f"{_failure_code(exc)}: preflight read failed; {progress}"
        ) from None
    if current != rows:
        raise _Failed(f"RULE_CONFLICT: unversioned inventory changed; {progress}")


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


def _selector(spec):
    return {k: v for k, v in spec.items() if k not in ("priority", "rule-type")}


def ensure(
    client, cluster, server, rule, position=None, auth=None, test=True, *, initial=None
):
    """Insert or move exactly one rule, keeping all other UUIDs in order.

    Positions are zero-based. Omit position to retain the current index or append.
    An explicit empty object-type selects a wildcard; omission selects connection.
    """
    return _target(
        client,
        cluster,
        server,
        rule,
        position,
        auth,
        test,
        absent=False,
        initial=initial,
    )


def remove(client, cluster, server, rule, auth=None, test=True, *, initial=None):
    """Remove a unique exact rule only, ignoring nonmatching selectors and actions."""
    return _target(
        client, cluster, server, rule, None, auth, test, absent=True, initial=initial
    )


def validate_rules(desired, *, plain=False):
    if not isinstance(desired, list):
        raise InvocationError("INPUT_INVALID: expected ordered list")
    try:
        want = [_rule(d, plain=plain) for d in desired]
    except _Invalid as error:
        raise InvocationError(str(error)) from None
    if any(x in want[:i] for i, x in enumerate(want)):
        raise InvocationError("INPUT_INVALID: Duplicate desired rules")
    return want


def validate_position(position):
    if position is not None and (type(position) is not int or position < 0):
        raise InvocationError("Expected a non-negative integer position")


def _target(client, cluster, server, rule, position, auth, test, *, absent, initial):
    _test(test)
    (spec,) = validate_rules([rule], plain=initial is not None and initial[2] is None)
    validate_position(position)
    flags, rows, v = _edit_inventory(client, cluster, server, auth, initial)
    want = [_spec(row) for row in rows]
    matches = [i for i, current in enumerate(want) if current == spec]
    if len(matches) > 1:
        raise _Invalid("RULE_CONFLICT: Ambiguous duplicate rules")
    if absent:
        if not matches:
            return _execute_plan(client, flags, rows, v, want, [], test)
        index = matches[0]
        want.pop(index)
        steps = [("remove", index, rows[index]["rule"])]
        return _execute_plan(client, flags, rows, v, want, steps, test)
    selector = _selector(spec)
    if any(current != spec and _selector(current) == selector for current in want):
        raise _Invalid(
            "RULE_CONFLICT: same selector with different rule-type or priority"
        )
    if matches:
        index = matches[0]
        if position is None or position == index:
            return _execute_plan(client, flags, rows, v, want, [], test)
        want.pop(index)
        action, uid = "move", rows[index]["rule"]
    else:
        action, uid = "insert", None
    if position is None:
        position = len(want)
    if position > len(want):
        raise _Invalid("Rule position out of bounds")
    want.insert(position, spec)
    return _execute_plan(client, flags, rows, v, want, [(action, position, uid)], test)


def rules_managed(
    client, cluster, server, desired, prune=False, auth=None, test=True, *, initial=None
):
    """Reconcile ordered rules, without applying cluster-wide changes implicitly."""
    _test(test)
    _test(prune)
    want = validate_rules(desired, plain=initial is not None and initial[2] is None)
    flags, rows, v = _edit_inventory(client, cluster, server, auth, initial)
    steps = _plan(rows, want, prune)
    return _execute_plan(client, flags, rows, v, want, steps, test)


def _execute_plan(client, flags, rows, v, want, steps, test):
    """Run explicit edits bound to the exact snapshot used to plan them."""
    plain = v is None
    if plain and (not steps or test):
        _unchanged(client, flags, rows, "no edits submitted")
    if not steps:
        return {}
    changes = {
        "old": [_spec(r) for r in rows],
        "new": want,
        "operations": [list(x) for x in steps],
    }
    if plain:
        changes["unversioned"] = True
    if test:
        return changes
    confirmed = []
    try:
        return _run_steps(client, flags, rows, v, want, steps, changes, confirmed)
    except (_Invalid, _Failed) as exc:
        if not confirmed:
            raise
        raise PartialChangeError(
            diagnostic(exc), {"rules": {"operations": confirmed}}
        ) from None


def _run_steps(client, flags, rows, v, want, steps, changes, confirmed):
    plain = v is None
    for verified, (action, pos, uid) in enumerate(steps):
        expected = [(_spec(row), row["rule"]) for row in rows]
        opts = list(flags) if plain else [*flags, _version(v)]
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
        if plain:
            _unchanged(client, flags, rows, warning)
        try:
            reply = client.run(args)
        except _Invalid as exc:
            if not verified:
                raise
            raise _Failed(f"{_failure_code(exc)}: {warning}") from None
        except _Failed as exc:
            code = str(exc).partition(":")[0]
            # A matching concurrent change cannot confirm an explicitly rejected edit.
            if is_refusal(exc):
                detail = (
                    warning if verified or plain else "RAC rejected the rule change"
                )
                raise _Failed(f"{code}: {detail}") from None
            if plain:
                # No server-side version check: another writer might have won.
                raise _Failed(unconfirmed) from None
            if action == "insert" and code in {
                "RAC_STDERR",
                "RAC_DECODE",
                "RAC_OUTPUT_LIMIT",
            }:
                raise _Failed(f"{unconfirmed}; write error: {code}") from None
            reply = None
            changes["reconciled_after_error"] = True
        try:
            if plain:
                rows = _plain_list(client, flags)
                # No trailer distinguishes an empty list from missing stdout.
                if not rows and not expected and _plain_list(client, flags):
                    raise _Failed(unconfirmed)
            else:
                rows, v = _fetch_rules(client, flags)
            if reply:
                # RAC may return only the new data version on update/remove.
                ack = list(_blocks(reply))
                if (
                    len(ack) != 1
                    or (plain and "data-version" in ack[0])
                    or ack[0].get("data-version", v) != v
                ):
                    raise _Failed(unconfirmed)
                if action != "insert" and set(ack[0]) == {"data-version"}:
                    acknowledged = None
                else:
                    acknowledged = _created_id(reply, "rule")
                if action == "insert":
                    expected[pos] = (want[pos], acknowledged)
                elif acknowledged and acknowledged != uid:
                    raise _Failed(unconfirmed)
        except (_Failed, _Invalid) as exc:
            code = _failure_code(exc) if verified else "RULE_UNCONFIRMED"
            raise _Failed(f"{code}: {warning}") from None
        if len(rows) != len(expected) or any(
            _spec(r) != spec or (rid and rid != r["rule"])
            for r, (spec, rid) in zip(rows, expected)
        ):
            raise _Failed(unconfirmed)
        confirmed.append(
            {
                "action": action,
                "rule": rows[pos]["rule"] if action == "insert" else uid,
                "position": pos,
            }
        )
    if [_spec(r) for r in rows] != want:
        raise _Failed("Rule list not confirmed")
    return changes


def apply_rules(client, cluster, confirm, mode="partial", auth=None):
    """Explicit cluster-wide activation, including pending rules on other servers."""
    if _id(cluster) != confirm or mode not in ("partial", "full"):
        raise InvocationError("Confirm cluster UUID and mode")
    client.run(["rule", "apply", _cluster(cluster), "--" + mode, *client.auth(auth)])
    return {"submitted": mode}
