"""Restrictive profiles and separately confirmed ACL changes."""

import base64

from saltext.onec.utils.errors import InvocationError, is_refusal
from saltext.onec.utils.normalization import public
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text

from .common import _cluster, _named, _remove_once, _version, _version_guard
from .infobase import infobases
from .policies import (
    _CATEGORIES,
    _RESTRICT,
    _acl,
    _input_text,
    _peer_acls,
    _projection,
    _read,
    _readback,
    _verify_peers,
)

_ROLES = {
    "privileged-mode-roles",
    "modules-not-available-for-extension",
    "modules-available-for-extension",
    "right-extension-definition-roles",
}
_BASE = {
    **dict.fromkeys(_RESTRICT, "no"),
    **dict.fromkeys(_CATEGORIES, "list"),
    **dict.fromkeys(_ROLES, ""),
}


def _get(client, flags, name):
    _input_text(name)
    data, _ = _read(client, "profile", flags)
    return _named(data, name), {r["name"]: r for r in data if r["name"] != name}


def _restricted(client, flags, row):
    if (
        not row
        or row.keys() - {"name", "descr", "data-version"} != _BASE.keys()
        or any(row[k] != v for k, v in _BASE.items())
    ):
        raise SettingsError(
            "PROFILE_UNSAFE: expected restrictive profile without exceptions"
        )
    for key in _CATEGORIES:
        if _acl(client, flags, row, key)[0]:
            raise SettingsError("PROFILE_ACL: explicit permissions found")


def ensure(client, name, cluster, auth, test):
    _test(test)
    flags = [_cluster(cluster), *client.auth(auth)]
    old, peers = _get(client, flags, name)
    if old:
        _restricted(client, flags, old)
        return {}
    result = {"created": name}
    if test:
        return result
    if _get(client, flags, name) != (None, peers):
        raise SettingsError("PROFILE_CONFLICT: inventory changed")
    # Native upsert: never supply a permission flag that could affect a racing creator.
    try:
        client.run(
            [
                "profile",
                "update",
                *flags,
                "--name=" + name,
                "--data-version=0000000000000000",
            ]
        )
    except CommandError as exc:
        if is_refusal(exc):
            raise
        result["reconciled_after_error"] = True
    with _readback():
        actual, others = _get(client, flags, name)
        if not actual or others != peers:
            raise CommandError("PROFILE_UNCONFIRMED: inspect profile before retry")
        _restricted(client, flags, actual)
    return result


def _existing(client, flags, name):
    row, peers = _get(client, flags, name)
    if not row:
        raise SettingsError("PROFILE_MISSING: security profile not found")
    return row, peers


def info(client, name, cluster, auth):
    row, _ = _existing(client, [_cluster(cluster), *client.auth(auth)], name)
    return public(
        {
            k: row[k]
            for k in ("name", "data-version", *_CATEGORIES, *sorted(_RESTRICT))
            if k in row
        }
        | {"settings": _projection("profile", row)}
    )


def _supported(category):
    if category not in _CATEGORIES:
        raise InvocationError("PROFILE_CATEGORY: invalid list category")


def acl(client, name, cluster, category, auth):
    _supported(category)
    flags = [_cluster(cluster), *client.auth(auth)]
    row, _ = _existing(client, flags, name)
    entries, _, _ = _acl(client, flags, row, category)
    return {
        "name": name,
        "category": category,
        "entries": sorted(entries),
        "data_version": row["data-version"],
    }


def _confirm(value, confirm, expected):
    if _input_text(value) != confirm or not expected:
        raise InvocationError(
            "PROFILE_CONFIRM: exact confirmation and version required"
        )
    try:
        _version_guard({}, expected, False)
    except SettingsError:
        raise InvocationError(
            "VERSION_INVALID: expected hexadecimal data_version"
        ) from None


def revoke(client, name, cluster, category, entry, confirm, expected, auth, test):
    _test(test)
    _supported(category)
    _confirm(entry, confirm, expected)
    flags = [_cluster(cluster), *client.auth(auth)]
    row, peers = _existing(client, flags, name)
    entries, cmd, key = _acl(client, flags, row, category)
    if entry not in entries:
        if any(other.casefold() == entry.casefold() for other in entries):
            raise SettingsError("PROFILE_CASE: ambiguous entry")
        return {}
    _version_guard(row, expected, True)
    result = {"revoked": entry, "category": category}
    acl_before = _peer_acls(client, flags, row, category)
    if test:
        return result
    result.update(
        _remove_once(
            client,
            [*cmd, "remove", "--" + key + "=" + entry, *flags, _version(expected)],
        )
    )
    with _readback():
        actual, others = _existing(client, flags, name)
        remaining, _, _ = _acl(client, flags, actual, category)
        acl_after = _peer_acls(client, flags, actual, category)
    del entries[entry]
    if (
        any(key.casefold() == entry.casefold() for key in remaining)
        or others != peers
        or {**actual, "data-version": expected} != row
    ):
        raise CommandError("PROFILE_UNCONFIRMED: check ACL and other permissions")
    _verify_peers(
        (entries, acl_before),
        (remaining, acl_after),
        {"revoked": entry, "category": category},
    )
    return result


def remove(client, name, cluster, confirm, expected, auth, test):
    _test(test)
    _confirm(name, confirm, expected)
    flags = [_cluster(cluster), *client.auth(auth)]
    row, peers = _get(client, flags, name)
    if not row:
        return {}
    _version_guard(row, expected, True)
    _restricted(client, flags, row)
    if infobases(client, cluster, auth):
        raise SettingsError("PROFILE_BOUND: registered infobases present")
    # Native remove has no version switch. Only safe with one external writer.
    if _get(client, flags, name) != (row, peers):
        raise SettingsError("PROFILE_CONFLICT: inventory changed")
    result = {"removed": name}
    if not test:
        result.update(
            _remove_once(client, ["profile", "remove", *flags, "--name=" + name])
        )
        with _readback():
            if _get(client, flags, name) != (None, peers):
                raise CommandError("PROFILE_UNCONFIRMED: verify removal")
    return result


def ensure_hash(
    client, name, cluster, category, entry, digest, confirm, expected, auth, test
):
    """Only add one explicitly confirmed checksum. Never replace an existing grant."""
    _test(test)
    _confirm(entry, confirm, expected)
    if category not in ("module", "addin"):
        raise InvocationError("PROFILE_CATEGORY: only module and addin accept hashes")
    try:
        raw = base64.b64decode(_text(digest), validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != digest:
            raise ValueError
    except ValueError:
        raise InvocationError(
            "PROFILE_HASH: expected canonical Base64 of 32 bytes"
        ) from None
    flags = [_cluster(cluster), *client.auth(auth)]
    row, peers = _existing(client, flags, name)
    entries, cmd, _ = _acl(client, flags, row, category)
    if any(key.casefold() == entry.casefold() for key in entries):
        if entries.get(entry, {}).get("hash") == digest:
            return {}
        raise SettingsError(
            "PROFILE_CONFLICT: inspect and revoke existing entry separately"
        )
    _version_guard(row, expected, True)
    result = {"granted": entry, "category": category}
    acl_before = _peer_acls(client, flags, row, category)
    if test:
        return result
    try:
        client.run(
            [
                *cmd,
                "update",
                "--name=" + entry,
                "--hash=" + digest,
                *flags,
                _version(expected),
            ]
        )
    except CommandError as exc:
        if is_refusal(exc):
            raise
        result["reconciled_after_error"] = True
    with _readback():
        actual, others = _existing(client, flags, name)
        new, _, _ = _acl(client, flags, actual, category)
        acl_after = _peer_acls(client, flags, actual, category)
    target = new.pop(entry, None)
    if (
        not target
        or target.get("hash") != digest
        or peers != others
        or {**actual, "data-version": expected} != row
    ):
        raise CommandError("PROFILE_UNCONFIRMED: inspect grants before retry")
    _verify_peers(
        (entries, acl_before),
        (new, acl_after),
        {"granted": entry, "category": category},
    )
    return result
