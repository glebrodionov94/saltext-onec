"""Versioned resource counters, observation-only limits and restrictive profile edits."""

from contextlib import contextmanager

from saltext.onec.utils.errors import InvocationError, PartialChangeError, is_refusal
from saltext.onec.utils.normalization import options, public
from saltext.onec.utils.parser import rows
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text

from .common import _cluster, _diff, _named, _options, _snapshot, _version

_CATEGORIES = ("directory", "app", "com", "addin", "module", "inet")
_METRICS = set(
    "duration cpu-time memory read write duration-dbms dbms-bytes service call number-of-active-sessions number-of-sessions".split()
)
_RESTRICT = set(
    "config priv crypto right-extension all-modules-extension technological-settings-change".split()
)
_REQUIRED = {
    "counter": {"collection-time", "filter-type", "group"},
    "limit": {"action", "counter"},
}


def _acl(client, flags, row, category):
    if category not in _CATEGORIES or row.get(category) != "list":
        raise SettingsError("PROFILE_MODE: explicit list required")
    cmd = ["profile", "acl", "--name=" + row["name"], category]
    key = "alias" if category == "directory" else "name"
    data, version = rows(
        client.run([*cmd, "list", *flags, "--get-data-version"]), key, layout="trailer"
    )
    if version != row["data-version"]:
        raise SettingsError("RAC_VERSION_CONFLICT: profile changed during ACL check")
    return {entry[key]: entry for entry in data}, cmd, key


def _peer_acls(client, flags, row, skip=None):
    return {
        category: _acl(client, flags, row, category)[0]
        for category in _CATEGORIES
        if category != skip and row.get(category) == "list"
    }


def _verify_peers(before, after, confirmed):
    if before != after:
        raise PartialChangeError(
            "PROFILE_CONFLICT: inspect other access entries", confirmed
        )


def _read(client, mode, flags, *, allow_plain=False):
    layout = "objects" if mode == "profile" else "trailer"
    return _snapshot(
        client, [mode, "list", *flags], "name", layout, allow_plain=allow_plain
    )


def _typed(mode, key, value):
    if key in {"descr", "filter"}:
        return "<redacted>"
    if mode == "profile" or (mode == "counter" and key in _METRICS):
        yes, no = ("yes", "no") if mode == "profile" else ("analyze", "not-analyze")
        if value not in (yes, no):
            raise SettingsError("POLICY_SCHEMA: unsupported flag")
        return value == yes
    if key in _METRICS or (key == "collection-time" and value != "current-call"):
        if not (value.isascii() and value.isdecimal() and len(value) <= 10):
            raise SettingsError("POLICY_SCHEMA: unsupported numeric value")
        number = int(value)
        if str(number) != value:  # no lossy round trip through an integer
            raise SettingsError("POLICY_SCHEMA: unsupported numeric value")
        return number
    return value


def _projection(mode, row):
    if mode == "limit" and row.get("action") != "none":
        return {}
    keys = _RESTRICT if mode == "profile" else _METRICS | _REQUIRED[mode]
    result = {}
    for key in sorted(keys.intersection(row)):
        value = _typed(mode, key, row[key])
        if mode == "profile" and value:
            continue  # update never grants privileges
        if key == "filter-type" and value in _SELECTIONS:
            continue  # not reusable without the private filter
        result[key] = value
    if result:
        try:
            _settings(mode, result)
        except InvocationError:
            raise SettingsError("POLICY_SCHEMA: unsupported policy value") from None
    return result


def _fields(mode, old, requested):
    return public(
        {
            key: {
                "old": _typed(mode, key, old[key]) if old else None,
                "new": _typed(mode, key, requested[key]),
            }
            for key in sorted(requested)
            if not old or old[key] != requested[key]
        }
    )


def inventory(client, mode, cluster, auth):
    data, _ = _read(
        client, mode, [_cluster(cluster), *client.auth(auth)], allow_plain=True
    )
    keys = _RESTRICT if mode == "profile" else _METRICS | _REQUIRED[mode]
    result = []
    for row in data:
        item = {k: v for k, v in row.items() if k == "name" or k in keys}
        if mode != "profile":
            item["settings"] = _projection(mode, row)
        result.append(item)
    return public(result)


_SELECTIONS = ("all-selected", "all-but-selected")


def _input_text(value, empty=False):
    try:
        return _text(value, empty=empty)
    except SettingsError:
        raise InvocationError("INPUT_INVALID: invalid RAC string") from None


def _settings(mode, settings):
    data = options(settings)
    if not data:
        raise InvocationError("POLICY_INPUT: settings required")
    if mode == "counter" and (
        ("filter" in data) != (data.get("filter-type") in _SELECTIONS)
    ):
        raise InvocationError(
            "COUNTER_FILTER: filter and selection type required together"
        )
    result = {}
    for key, value in data.items():
        if mode == "profile":
            if key not in _RESTRICT or value is not False:
                raise InvocationError(
                    "PROFILE_RESTRICT: only explicit false restrictions are supported"
                )
            result[key] = "no"
        elif key in _METRICS:
            if mode == "counter":
                result[key] = "analyze" if _test(value) else "not-analyze"
            elif type(value) is int and 0 <= value <= 2147483647:
                result[key] = str(value)
            else:
                raise InvocationError("LIMIT_INPUT: expected non-negative integer")
        elif key == "descr":
            result[key] = _input_text(value, empty=True)
        elif (
            mode == "counter"
            and key == "collection-time"
            and (
                value == "current-call"
                or type(value) is int
                and 1 <= value <= 2147483647
            )
        ):
            result[key] = str(value)
        elif (
            mode == "counter"
            and key == "group"
            and value in ("users", "data-separation")
        ):
            result[key] = value
        elif (
            mode == "counter"
            and key == "filter-type"
            and value in ("all", *_SELECTIONS)
        ):
            result[key] = value
        elif mode == "counter" and key == "filter":
            result[key] = _input_text(value)
        elif mode == "limit" and key == "action" and value == "none":
            result[key] = value
        elif mode == "limit" and key == "counter":
            result[key] = _input_text(value)
        else:
            raise InvocationError("POLICY_INPUT: unsupported setting or value")
    return result


def _observation(existing):
    if existing.get("action") != "none" or not existing.get("counter"):
        raise SettingsError("LIMIT_PROTECTED: only observation limits are supported")
    _text(existing["counter"])


def _check_binding(client, mode, flags, name, existing, desired):
    if mode == "profile":
        return
    if mode == "counter":
        if existing:
            kind = existing.get("filter-type")
            if kind in _SELECTIONS:
                value = _text(existing.get("filter"))
                if desired is not None:
                    if (
                        desired.get("filter-type") != kind
                        or desired["group"] != existing.get("group")
                        or desired.get("filter", value) != value
                    ):
                        raise SettingsError(
                            "COUNTER_FILTER: refusing to change existing selection"
                        )
                    desired["filter"] = value
            elif (
                kind != "all"
                or existing.get("filter") != ""
                or (desired is not None and desired.get("filter-type") != "all")
            ):
                raise SettingsError(
                    "COUNTER_FILTER: refusing to change existing selection"
                )
        if existing:
            limits, _ = _read(client, "limit", flags)
            if any(
                not item.get("counter") or item["counter"].casefold() == name.casefold()
                for item in limits
            ):
                raise SettingsError("COUNTER_BOUND: remove dependent limits first")
        return
    if existing and desired is None:
        _observation(existing)
    if desired is not None:
        if existing and existing["counter"] != desired["counter"]:
            raise SettingsError("LIMIT_PROTECTED: refusing to rebind limit")
        counters, _ = _read(client, "counter", flags)
        counter = _named(counters, desired["counter"])
        if not counter or any(
            counter.get(k) != "analyze"
            for k in _METRICS & desired.keys()
            if desired[k] != "0"
        ):
            raise SettingsError("LIMIT_COUNTER: missing counter or metric")


@contextmanager
def _readback(mode="profile"):
    """Only wrap verification, never an explicit refusal of the write."""
    try:
        yield
    except (CommandError, SettingsError):
        code = "PROFILE_UNCONFIRMED" if mode == "profile" else "POLICY_UNCONFIRMED"
        raise CommandError(f"{code}: inspect actual state before retrying") from None


def _write(client, mode, flags, name, cmd, before, desired):
    old = _named(before, name) or {}
    if mode == "profile":
        acl_before = _peer_acls(client, flags, old)
    metadata = {}
    try:
        client.run(cmd)
    except CommandError as exc:
        if is_refusal(exc):
            raise
        metadata["reconciled_after_error"] = True
    with _readback(mode):
        after, _ = _read(client, mode, flags)
        actual = _named(after, name)

    def peers(items):
        return {row["name"]: row for row in items if row["name"] != name}

    if peers(before) != peers(after):
        raise CommandError("POLICY_CONFLICT: unexpected change to peer records")
    if desired is None:
        ok = not actual
    else:
        expected = {k: v for k, v in {**old, **desired}.items() if k != "data-version"}
        ok = bool(actual) and all(actual.get(k) == v for k, v in expected.items())
    if not ok:
        raise CommandError("POLICY_UNCONFIRMED: inspect policy before next apply")
    if mode == "profile":
        with _readback(mode):
            acl_after = _peer_acls(client, flags, actual)
        _verify_peers(
            acl_before,
            acl_after,
            {"updated": name, "fields": _fields(mode, old, desired)},
        )
    return metadata


def _replacement(mode, old, requested):
    """Rebuild RAC's replacement payload without defaulting unseen metrics."""
    desired = dict(requested)
    if not old:
        if not _REQUIRED[mode] <= desired.keys():
            raise InvocationError("POLICY_INPUT: missing required options")
        if not any(desired.get(k) not in (None, "not-analyze", "0") for k in _METRICS):
            raise InvocationError("POLICY_INPUT: at least one active metric required")
        return desired

    required = _METRICS | _REQUIRED[mode]
    if not required <= old.keys():
        raise SettingsError("POLICY_SCHEMA: incomplete replacement snapshot")
    extra = "filter" if mode == "counter" else "error-message"
    if old.keys() - required - {"name", "descr", extra}:
        raise SettingsError("POLICY_SCHEMA: unsupported fields in existing policy")
    _projection(mode, old)
    # The private selection is checked and restored separately in _check_binding.
    for key in sorted(old.keys() - requested.keys() - {"name", "filter"}):
        value = _text(old[key], empty=key in {"descr", "error-message"})
        if value:
            desired[key] = value
    return desired


def reconcile(client, mode, name, cluster, settings, auth, test, *, create=False):
    _test(test)
    _input_text(name)
    requested = _settings(mode, settings)
    flags = [_cluster(cluster), *client.auth(auth)]
    before, version = _read(client, mode, flags)
    old = _named(before, name)
    if not old and (not create or mode == "profile"):
        raise SettingsError("POLICY_MISSING: managed never creates")
    if old and mode == "limit":
        _observation(old)
    if old and not _diff(old, requested):
        if mode == "limit":
            if _METRICS.isdisjoint(old):
                raise SettingsError("POLICY_SCHEMA: missing limit thresholds")
            _projection(mode, old)
            _check_binding(client, mode, flags, name, old, old)
        return {}
    if mode == "profile":
        version = old["data-version"]
        desired = {key: value for key, value in requested.items() if old[key] != value}
        if test:
            _peer_acls(client, flags, old)
    else:
        desired = _replacement(mode, old, requested)
    _check_binding(client, mode, flags, name, old, desired)
    result = {
        "updated" if old else "created": name,
        "fields": _fields(mode, old, requested),
    }
    cmd = [
        mode,
        "update",
        *flags,
        "--name=" + name,
        *_options(desired),
        _version(version),
    ]
    if not test:
        result.update(_write(client, mode, flags, name, cmd, before, desired))
    return result


def remove(client, mode, name, cluster, confirm, auth, test):
    _test(test)
    if _input_text(name) != confirm or mode not in ("counter", "limit"):
        raise InvocationError("POLICY_CONFIRM: exact name required")
    flags = [_cluster(cluster), *client.auth(auth)]
    before, version = _read(client, mode, flags)
    old = _named(before, name)
    if not old:
        return {}
    _check_binding(client, mode, flags, name, old, None)
    result = {"removed": name}
    if not test:
        cmd = [mode, "remove", *flags, "--name=" + name, _version(version)]
        result.update(_write(client, mode, flags, name, cmd, before, None))
    return result
