"""Versioned per-IB pending service settings; never implicitly activate."""

from saltext.onec.utils.errors import WRITE_ERRORS, InvocationError, is_refusal
from saltext.onec.utils.normalization import options, public
from saltext.onec.utils.parser import _blocks, canonical_id
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text, input_id

from .common import _cluster, _diff, _options, _snapshot, _version, _version_guard
from .inventory import _SETTING_FIELDS as _FIELDS
from .inventory import (
    _legacy_server_settings,
    _legacy_server_supported,
    _setting_rows,
    _typed_settings,
    _valid_setting,
)


def _desired(scope, settings):
    data = options(settings)
    if not data or data.keys() - _FIELDS[scope]:
        raise InvocationError("SERVICE_INPUT: unsupported or empty settings")
    for key, value in data.items():
        if not _valid_setting(key, value):
            raise InvocationError("SERVICE_INPUT: invalid value")
        data[key] = str(value)
    return data


def _validate_version(expected):
    try:
        _version_guard({}, expected, False)
    except SettingsError as error:
        raise InvocationError(str(error)) from None


class Settings:
    def __init__(self, client, scope, cluster, server, auth):
        if scope not in ("server", "cluster") or (scope == "server") != (
            server is not None
        ):
            raise InvocationError(
                "SERVICE_SCOPE: server UUID required only for server scope"
            )
        self.client = client
        self.scope = scope
        self.mode = "service-setting-" + scope
        self._scope_flags = [_cluster(cluster)]
        if server is not None:
            self._scope_flags.append("--server=" + input_id(server))
        self._auth = auth
        self._flags = None

    @property
    def flags(self):
        # Bind credentials only after validating the complete operation.
        if self._flags is None:
            cluster, *server = self._scope_flags
            self._flags = [cluster, *self.client.auth(self._auth), *server]
        return self._flags

    def _read(self, *, allow_plain=False):
        data, v = _snapshot(
            self.client,
            [self.mode, "list", *self.flags],
            "setting",
            "trailer",
            allow_plain=allow_plain,
        )
        return _setting_rows(data, self._scope_flags), v

    def _project(self, row):
        keys = _FIELDS[self.scope] | {"setting", "service", "active", "infobase-name"}
        result = {k: v for k, v in row.items() if k in keys}
        if row["service"] == "18" and row["infobase-name"]:
            result["settings"] = _typed_settings(self.scope, row)
        return result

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
        return public(
            {
                "data_version": version,
                "settings": [self._project(row) for row in data.values()],
            }
        )

    def _submit(self, cmd, result):
        """Send a single command. Only uncertain failures permit reconciliation."""
        try:
            return self.client.run(cmd)
        except CommandError as error:
            code = str(error).partition(":")[0]
            if is_refusal(error):
                raise CommandError(
                    f"{code}: RAC rejected the service operation"
                ) from None
            if code not in WRITE_ERRORS or (
                cmd[1] == "insert"
                and code in {"RAC_STDERR", "RAC_DECODE", "RAC_OUTPUT_LIMIT"}
            ):
                raise CommandError(
                    "SERVICE_UNCONFIRMED: inspect settings before retry"
                ) from None
            result["reconciled_after_error"] = True
            return None

    def _submit_and_read(self, cmd, result, target=None):
        # A refusal from the write itself must never be treated as an uncertain read.
        output = self._submit(cmd, result)
        try:
            if not isinstance(output, str) and not result.get("reconciled_after_error"):
                raise SettingsError("SERVICE_SCHEMA: invalid acknowledgement")
            ack = {}
            if output:
                records = list(_blocks(output))
                if len(records) != 1 or records[0].keys() - {"setting", "data-version"}:
                    raise SettingsError("SERVICE_SCHEMA: invalid acknowledgement")
                ack = records[0]
            uid = canonical_id(ack["setting"]) if "setting" in ack else None
            if cmd[1] == "insert":
                if output is not None and not uid:
                    raise SettingsError("SERVICE_SCHEMA: missing created identity")
            elif uid and uid != target:
                raise SettingsError("SERVICE_SCOPE: unexpected acknowledgement")
            rows, version = self._read()
            if ack.get("data-version", version) != version:
                raise SettingsError("SERVICE_SCHEMA: conflicting list version")
            return rows, uid
        except (SettingsError, CommandError):
            raise CommandError(
                "SERVICE_UNCONFIRMED: inspect inventory before retry"
            ) from None

    def change(
        self, action, service, infobase_name, settings, expected, test, confirm=None
    ):
        _test(test)
        if type(service) is not int or service != 18:
            raise InvocationError("SERVICE_INPUT: only service 18 supported")
        try:
            key = str(service), _text(infobase_name).casefold()
        except SettingsError:
            raise InvocationError("SERVICE_INPUT: invalid infobase name") from None
        _validate_version(expected)
        if action == "remove":
            confirm = input_id(confirm)
            if expected is None:
                raise InvocationError("SERVICE_CONFIRM: expected_data_version required")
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
            changes = {"updated": old["setting"]} if diff else {}
        elif action == "ensure":
            operation = "insert"
            changes = {"created": infobase_name}
        else:
            raise SettingsError("SERVICE_MISSING: managed never creates")
        _version_guard({"data-version": version}, expected, changes)
        if not changes:
            return {}
        if old and old["active"] != "no":
            raise SettingsError("SERVICE_ACTIVE: changes to active settings refused")
        before = _typed_settings(self.scope, old or {})
        after_values = _typed_settings(self.scope, desired)
        changes["fields"] = public(
            {
                key: {"old": before.get(key), "new": after_values.get(key)}
                for key in (before if operation == "remove" else after_values)
                if before.get(key) != after_values.get(key)
            }
        )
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
        after, ack = self._submit_and_read(
            cmd, changes, old["setting"] if old else None
        )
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
                and all(actual.get(k) == v for k, v in desired.items())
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
            raise InvocationError(
                "SERVICE_CONFIRM: review and confirm all pending cluster UUIDs and version"
            )
        reviewed = {input_id(item) for item in confirm}
        if len(reviewed) != len(confirm):
            raise InvocationError("SERVICE_CONFIRM: duplicate UUID")
        _validate_version(expected)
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
        result = {"activated": sorted(pending)}
        if test:
            return result
        after, _ = self._submit_and_read(
            [self.mode, "apply", *self.flags, _version(v)], result
        )
        if after != {key: {**row, "active": "yes"} for key, row in before.items()}:
            raise CommandError(
                "SERVICE_UNCONFIRMED: check status and all cluster settings before retry"
            )
        return result
