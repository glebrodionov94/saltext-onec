"""Versioned per-IB pending service settings; never implicitly activate."""

from saltext.onec.utils.normalization import options, public
from saltext.onec.utils.parser import canonical_id, created_id
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text

from .common import _cluster, _diff, _options, _snapshot, _version, _version_guard
from .inventory import (
    _check_setting_scope,
    _legacy_server_settings,
    _legacy_server_supported,
)

_COUNTS = {
    "number-of-days-for-request-statistics-accumulation",
    "number-of-requests-to-change-access-speed",
    "number-of-days-before-data-transfer",
}
_PRIORITY = "service-data-write-servers-priority"
_SPEED = "service-data-access-speed"
_SIZE = "max-service-data-size"
_FIELDS = {"cluster": _COUNTS | {_PRIORITY}, "server": {_SIZE, _SPEED}}


def _desired(scope, settings):
    data = options(settings)
    if not data or data.keys() - _FIELDS[scope]:
        raise SettingsError("SERVICE_INPUT: unsupported or empty settings")
    for key, value in data.items():
        if key == _SPEED:
            ok = value in ("high", "low")
        elif key == _PRIORITY:
            ok = value in (
                "first-with-high-speed-data-access",
                "first-with-low-speed-data-access",
            )
        elif key == _SIZE:
            ok = type(value) is int and 0 <= value <= 2**63 - 1
        else:
            ok = type(value) is int and 1 <= value <= 2147483647
        if not ok:
            raise SettingsError("SERVICE_INPUT: invalid value")
        data[key] = str(value)
    return data


class Settings:
    def __init__(self, client, scope, cluster, server, auth):
        if scope not in ("server", "cluster") or (scope == "server") != (
            server is not None
        ):
            raise SettingsError(
                "SERVICE_SCOPE: server UUID required only for server scope"
            )
        self.client = client
        self.scope = scope
        self.mode = "service-setting-" + scope
        self.flags = [_cluster(cluster), *client.auth(auth)]
        if server is not None:
            self.flags.append("--server=" + canonical_id(server))

    def _read(self, *, allow_plain=False):
        data, v = _snapshot(
            self.client,
            [self.mode, "list", *self.flags],
            "setting",
            "trailer",
            allow_plain=allow_plain,
        )
        result = {}
        for row in data:
            _check_setting_scope(row, self.flags)
            service = _text(row.get("service"))
            ib = _text(row.get("infobase-name"), empty=True)
            if (
                not service.isascii()
                or not service.isdecimal()
                or service.startswith("0")
                or row.get("active") not in ("yes", "no")
            ):
                raise SettingsError("SERVICE_SCHEMA: incomplete inventory")
            key = service, ib.casefold()
            if key in result:
                raise SettingsError("SERVICE_DUPLICATE: ambiguous service and infobase")
            result[key] = row
        return result, v

    def snapshot(self):
        try:
            data, version = self._read(allow_plain=True)
        except CommandError as error:
            if not _legacy_server_supported(self.client, self.mode, error):
                raise
            return {
                "data_version": None,
                "settings": _legacy_server_settings(self.client, self.flags),
            }
        keys = _FIELDS[self.scope] | {"setting", "service", "active", "infobase-name"}
        return public(
            {
                "data_version": version,
                "settings": [
                    {k: v for k, v in row.items() if k in keys} for row in data.values()
                ],
            }
        )

    def _submit(self, cmd, result):
        """Send a single command. Only uncertain failures permit reconciliation."""
        try:
            return self.client.run(cmd)
        except CommandError as error:
            code = str(error).partition(":")[0]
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
                "RAC_VERSION_CONFLICT",
                "RAC_SERVICE_CONNECTION",
            }:
                raise CommandError(
                    f"{code}: RAC rejected the service operation"
                ) from None
            if code not in {
                "RAC_TIMEOUT",
                "RAC_SIGNAL",
                "RAC_IO",
                "RAC_FAILED",
                "RAS_UNAVAILABLE",
                "RAC_OUTPUT_LIMIT",
                "RAC_DECODE",
                "RAC_STDERR",
            } or (
                cmd[1] == "insert"
                and code in {"RAC_STDERR", "RAC_DECODE", "RAC_OUTPUT_LIMIT"}
            ):
                raise CommandError(
                    "SERVICE_UNCONFIRMED: inspect settings before retry"
                ) from None
            result["reconciled_after_error"] = True
            return None

    def change(
        self, action, service, infobase_name, settings, expected, test, confirm=None
    ):
        _test(test)
        if type(service) is not int or service != 18:
            raise SettingsError("SERVICE_INPUT: only service 18 supported")
        key = str(service), _text(infobase_name).casefold()
        if action == "remove":
            confirm = canonical_id(confirm)
            if expected is None:
                raise SettingsError("SERVICE_CONFIRM: expected_data_version required")
            desired = {}
        else:
            desired = _desired(self.scope, settings)
        peers, version = self._read()
        old = peers.pop(key, None)
        if old and old["infobase-name"] != infobase_name:
            raise SettingsError("SERVICE_CASE: exact name required")
        if action == "remove":
            if (old and old["setting"] != confirm) or any(
                row["setting"] == confirm for row in peers.values()
            ):
                raise SettingsError("SERVICE_CONFIRM: UUID does not match target")
            operation = "remove"
            changes = {"removed": confirm} if old else {}
        elif old:
            operation = "update"
            diff = _diff(old, desired)
            changes = (
                {"updated": old["setting"], "fields": public(diff)} if diff else {}
            )
        elif action == "ensure":
            operation = "insert"
            changes = {"created": infobase_name, "fields": sorted(public(desired))}
        else:
            raise SettingsError("SERVICE_MISSING: managed never creates")
        _version_guard({"data-version": version}, expected, changes)
        if not changes:
            return {}
        if old and old["active"] != "no":
            raise SettingsError("SERVICE_ACTIVE: changes to active settings refused")
        if test:
            return changes
        target = (
            ["--setting=" + old["setting"]]
            if old
            else ["--service=18", "--infobase-name=" + infobase_name]
        )
        cmd = [
            self.mode,
            operation,
            *self.flags,
            *target,
            *_options(desired),
            _version(version),
        ]
        output = self._submit(cmd, changes)
        ack = created_id(output, "setting") if not old and output is not None else None
        after, _ = self._read()
        actual = after.pop(key, None)
        if operation == "remove":
            ok = actual is None
        elif old:
            ok = actual == {**old, **desired}
        else:
            ok = (
                actual
                and actual["infobase-name"] == infobase_name
                and actual["active"] == "no"
                and (not ack or actual["setting"] == ack)
                and not _diff(actual, desired)
            )
        if not ok or peers != after:
            raise CommandError("SERVICE_UNCONFIRMED: inspect inventory before retry")
        if not old:
            changes["created"] = actual["setting"]
        return changes

    def activate_cluster(self, confirm, expected, test):
        """Activate exactly the reviewed pending cluster list, never a server list."""
        _test(test)
        if (
            self.scope != "cluster"
            or not isinstance(confirm, list)
            or not confirm
            or not expected
        ):
            raise SettingsError(
                "SERVICE_CONFIRM: review and confirm all pending cluster UUIDs and version"
            )
        reviewed = {canonical_id(item) for item in confirm}
        if len(reviewed) != len(confirm):
            raise SettingsError("SERVICE_CONFIRM: duplicate UUID")
        _version_guard({}, expected, False)
        before, v = self._read()
        pending = {row["setting"] for row in before.values() if row["active"] == "no"}
        if not pending and reviewed <= {row["setting"] for row in before.values()}:
            return {}
        if pending != reviewed:
            raise SettingsError("SERVICE_CONFIRM: pending inventory changed")
        _version_guard({"data-version": v}, expected, True)
        keys = _FIELDS["cluster"] | {
            "setting",
            "service",
            "active",
            "infobase-name",
            "scalability",
        }
        for row in before.values():
            if row["active"] == "yes":
                continue
            if (
                row.keys() != keys
                or row["service"] != "18"
                or not row["infobase-name"]
                or row["scalability"] != "no"
            ):
                raise SettingsError("SERVICE_SCOPE: unsupported pending settings")
            if any(
                not value.isascii() or not value.isdecimal() or len(value) > 10
                for value in (row[k] for k in _COUNTS)
            ):
                raise SettingsError("SERVICE_SCHEMA: invalid pending counts")
            _desired(
                "cluster",
                {_PRIORITY: row[_PRIORITY], **{k: int(row[k]) for k in _COUNTS}},
            )
        result = {"activated": sorted(pending)}
        if test:
            return result
        self._submit([self.mode, "apply", *self.flags, _version(v)], result)
        after, _ = self._read()
        if after != {key: {**row, "active": "yes"} for key, row in before.items()}:
            raise CommandError(
                "SERVICE_UNCONFIRMED: check status and all cluster settings before retry"
            )
        return result
