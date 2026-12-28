"""Internal RAC common operations; client is bound by the caller."""

import re

from saltext.onec.utils.errors import WRITE_ERRORS, PartialChangeError, is_refusal
from saltext.onec.utils.normalization import public
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import VersionConflict, VersionFlagUnsupported
from saltext.onec.utils.validation import _text, input_id


def _pick(rows, keys):
    return [{k: r[k] for k in keys.split() if k in r} for r in rows]


def _cluster(cluster):
    return "--cluster=" + input_id(cluster)


def _version(v):
    if not v or not re.fullmatch("[a-fA-F0-9]+", v):
        raise _Invalid("Missing or invalid data-version")
    return "--data-version=" + v


def _remove_once(client, args):
    """Return uncertainty metadata. Caller must independently verify absence."""
    try:
        client.run(args)
    except _Failed as exc:
        if is_refusal(exc):
            raise
        return {"reconciled_after_error": True}
    return {}


def _named(rows, name):
    matches = [
        r for r in rows if _text(r.get("name")).casefold() == _text(name).casefold()
    ]
    if len(matches) > 1 or (matches and matches[0]["name"] != name):
        raise _Invalid("Ambiguous or differently cased name")
    return matches[0] if matches else None


def _snapshot(client, args, key, layout, *, allow_plain=False):
    """Only opt-in inventory may retry a rejected version flag, never writes."""
    operation = args[2] if args[1] == "admin" else args[1]
    if operation not in ("list", "info"):
        raise _Invalid("Expected a read-only RAC command")
    try:
        text = client.run([*args, "--get-data-version"])
    except VersionFlagUnsupported:
        if not allow_plain:
            raise
        data, _ = _rows(client.run(args), key)
        if layout == "detail":
            for row in data:
                row["data-version"] = None
        return data, None
    return _rows(text, key, layout=layout)


def _one(client, args, key, uid, *, allow_plain=False):
    rows, _ = _snapshot(client, args, key, "detail", allow_plain=allow_plain)
    if len(rows) != 1 or rows[0][key] != _id(uid):
        raise _Invalid("Unexpected RAC identity")
    return rows[0]


def _diff(row, desired):
    if not desired.keys() <= row.keys():
        raise _Invalid("Missing or unsupported property")
    return {k: {"old": row[k], "new": v} for k, v in desired.items() if row[k] != v}


def _options(values):
    return ["--" + k + "=" + v for k, v in values.items()]


def _verified_change(client, args, read, desired, *, before=None):
    # Never replay a possibly committed write.
    recovery = {}
    try:
        client.run(args)
    except VersionConflict as conflict:
        # A concurrent change is never our success, even if it matches the request.
        try:
            read()
        except (_Failed, _Invalid):
            raise conflict from None
        raise
    except _Failed as exc:
        if is_refusal(exc):
            raise
        code = str(exc).partition(":")[0]
        recovery = {
            "reconciled_after_error": True,
            "write_error": code if code in WRITE_ERRORS else "RAC_FAILED",
        }
    try:
        actual = read()
        missing = _diff(actual, desired)
    except VersionFlagUnsupported:
        raise VersionFlagUnsupported(
            "RAC_UNCONFIRMED: versioned readback unavailable"
        ) from None
    except (_Failed, _Invalid) as exc:
        if str(exc).partition(":")[0] in {"RAC_IDENTITY_CONFLICT", "AGENT_CONFLICT"}:
            raise _Invalid(
                "RAC_UNCONFIRMED: RAC_IDENTITY_CONFLICT during verification"
            ) from None
        raise _Failed("RAC_UNCONFIRMED: unable to verify update") from None
    if missing:
        if before is not None and not recovery:
            confirmed = {
                k: v for k, v in _diff(before, desired).items() if k not in missing
            }
            if confirmed:
                raise PartialChangeError(
                    "RAC_UNCONFIRMED: Update not confirmed", public(confirmed)
                )
        raise _Failed("RAC_UNCONFIRMED: Update not confirmed")
    return recovery


def _version_guard(row, expected, changes):
    """An optional snapshot token guards writes but never invalidates convergence."""
    if expected is None:
        return
    if not isinstance(expected, str) or not re.fullmatch(
        "[a-fA-F0-9]{1,256}", expected
    ):
        raise _Invalid("VERSION_INVALID: expected a hexadecimal data_version string")
    if changes and row.get("data-version") != expected:
        raise _Invalid(
            "RAC_VERSION_CONFLICT: object changed since inspection; refresh info before updating"
        )
