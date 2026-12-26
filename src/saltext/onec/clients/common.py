"""Internal RAC common operations; client is bound by the caller."""

import re

from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import VersionConflict
from saltext.onec.utils.validation import _text


def _pick(rows, keys):
    return [{k: r[k] for k in keys.split() if k in r} for r in rows]


def _cluster(cluster):
    return "--cluster=" + _id(cluster)


def _version(v):
    if not v or not re.fullmatch("[a-fA-F0-9]+", v):
        raise _Invalid("Missing or invalid data-version")
    return "--data-version=" + v


def _remove_once(client, args):
    """Return uncertainty metadata. Caller must independently verify absence."""
    try:
        client.run(args)
    except _Failed:
        return {"reconciled_after_error": True}
    return {}


def _named(rows, name):
    matches = [
        r for r in rows if _text(r.get("name")).casefold() == _text(name).casefold()
    ]
    if len(matches) > 1 or (matches and matches[0]["name"] != name):
        raise _Invalid("Ambiguous or differently cased name")
    return matches[0] if matches else None


def _one(client, args, key, uid):
    rows, _ = _rows(client.run([*args, "--get-data-version"]), key, layout="detail")
    if len(rows) != 1 or rows[0][key] != _id(uid):
        raise _Invalid("Unexpected RAC identity")
    return rows[0]


def _diff(row, desired):
    if not desired.keys() <= row.keys():
        raise _Invalid("Missing or unsupported property")
    return {k: {"old": row[k], "new": v} for k, v in desired.items() if row[k] != v}


def _options(values):
    return ["--" + k + "=" + v for k, v in values.items()]


def _verified_change(client, args, read, desired):
    # Never replay a possibly committed write.
    try:
        client.run(args)
    except VersionConflict as conflict:
        # A concurrent change is never our success, even if it matches the request.
        try:
            read()
        except (_Failed, _Invalid):
            raise conflict from None
        raise
    except _Failed:
        pass
    if _diff(read(), desired):
        raise _Failed("Update not confirmed")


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
