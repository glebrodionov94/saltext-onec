"""Versioned resource counters, observation-only limits and restrictive profile edits."""

from saltext.onec.utils.errors import is_refusal
from saltext.onec.utils.normalization import options, public
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text

from .common import _cluster, _diff, _named, _options, _snapshot, _version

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


def _read(client, mode, flags, *, allow_plain=False):
    layout = "objects" if mode == "profile" else "trailer"
    return _snapshot(
        client, [mode, "list", *flags], "name", layout, allow_plain=allow_plain
    )


def inventory(client, mode, cluster, auth):
    data, _ = _read(
        client, mode, [_cluster(cluster), *client.auth(auth)], allow_plain=True
    )
    keys = _RESTRICT if mode == "profile" else _METRICS | _REQUIRED[mode]
    return public(
        [{k: v for k, v in row.items() if k == "name" or k in keys} for row in data]
    )


_SELECTIONS = ("all-selected", "all-but-selected")


def _settings(mode, settings):
    data = options(settings)
    if not data:
        raise SettingsError("POLICY_INPUT: settings required")
    if mode == "counter" and (
        ("filter" in data) != (data.get("filter-type") in _SELECTIONS)
    ):
        raise SettingsError(
            "COUNTER_FILTER: filter and selection type required together"
        )
    result = {}
    for key, value in data.items():
        if mode == "profile":
            if key not in _RESTRICT or value is not False:
                raise SettingsError(
                    "PROFILE_RESTRICT: only explicit false restrictions are supported"
                )
            result[key] = "no"
        elif key in _METRICS:
            if mode == "counter":
                result[key] = "analyze" if _test(value) else "not-analyze"
            elif type(value) is int and 0 <= value <= 2147483647:
                result[key] = str(value)
            else:
                raise SettingsError("LIMIT_INPUT: expected non-negative integer")
        elif key == "descr":
            result[key] = _text(value, empty=True)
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
            result[key] = _text(value)
        elif mode == "limit" and key == "action" and value == "none":
            result[key] = value
        elif mode == "limit" and key == "counter":
            result[key] = _text(value)
        else:
            raise SettingsError("POLICY_INPUT: unsupported setting or value")
    return result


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
    if existing and (existing.get("action") != "none" or not existing.get("counter")):
        raise SettingsError("LIMIT_PROTECTED: only observation limits are supported")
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


def _write(client, mode, flags, name, cmd, before, desired):
    metadata = {}
    try:
        client.run(cmd)
    except CommandError as exc:
        if is_refusal(exc):
            raise
        metadata["reconciled_after_error"] = True
    after, _ = _read(client, mode, flags)
    actual = _named(after, name)

    def peers(items):
        return {row["name"]: row for row in items if row["name"] != name}

    if peers(before) != peers(after):
        raise CommandError("POLICY_CONFLICT: unexpected change to peer records")
    if desired is None:
        ok = not actual
    else:
        old = _named(before, name) or {}
        expected = {k: v for k, v in {**old, **desired}.items() if k != "data-version"}
        ok = bool(actual) and all(actual.get(k) == v for k, v in expected.items())
    if not ok:
        raise CommandError("POLICY_UNCONFIRMED: inspect policy before next apply")
    return metadata


def reconcile(client, mode, name, cluster, settings, auth, test, *, create=False):
    _test(test)
    _text(name)
    requested = _settings(mode, settings)
    flags = [_cluster(cluster), *client.auth(auth)]
    before, version = _read(client, mode, flags)
    old = _named(before, name)
    if not old and (not create or mode == "profile"):
        raise SettingsError("POLICY_MISSING: managed never creates")
    if old and not _diff(old, requested):
        return {}
    desired = dict(requested)
    if mode == "profile":
        version = old["data-version"]
    else:
        # RAC update replaces metrics omitted from argv with defaults.
        if old:
            extras = {"filter"} if mode == "counter" else {"error-message"}
            if old.keys() - _REQUIRED[mode] - _METRICS - {"name", "descr"} - extras:
                raise SettingsError(
                    "POLICY_SCHEMA: unsupported fields in existing policy"
                )
            for k in sorted(
                (_METRICS | {"descr", "error-message"}).intersection(old)
                - requested.keys()
            ):
                value = _text(old[k], empty=True)
                if k in _METRICS:
                    if mode == "counter" and value not in ("analyze", "not-analyze"):
                        raise SettingsError("POLICY_SCHEMA: unsupported analysis flag")
                    if mode == "limit" and not (value.isascii() and value.isdecimal()):
                        raise SettingsError("POLICY_SCHEMA: unsupported threshold")
                if value:
                    desired[k] = value
        for k in sorted(_REQUIRED[mode]):
            if k not in requested:
                if not old or not old.get(k):
                    raise SettingsError("POLICY_INPUT: missing required options")
                desired[k] = _text(old[k])
        if not old and not any(
            desired.get(k) not in (None, "not-analyze", "0") for k in _METRICS
        ):
            raise SettingsError("POLICY_INPUT: at least one active metric required")
    _check_binding(client, mode, flags, name, old, desired)
    result = {
        "updated" if old else "created": name,
        "fields": sorted(public(requested)),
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
    if _text(name) != confirm or mode not in ("counter", "limit"):
        raise SettingsError("POLICY_CONFIRM: exact name required")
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
