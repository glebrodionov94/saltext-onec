"""Read service settings and storage metadata without exposing paths or secrets."""

from saltext.onec.utils import capabilities, transport
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.normalization import public
from saltext.onec.utils.parser import canonical_id, rows
from saltext.onec.utils.transport import SettingsError
from saltext.onec.utils.validation import _text, input_id

from .common import _cluster, _pick


def _legacy_server_supported(client, mode, error):
    if (
        mode != "service-setting-server"
        or str(error).partition(":")[0] != "RAC_UNSUPPORTED"
    ):
        return False
    # The failed read bound the profile. RacClient.run would append the RAS endpoint.
    modes = capabilities.modes(transport.run(client._connection, "rac", ["help"]))
    return "service-setting" in modes and not {
        mode,
        "service-setting-cluster",
    }.intersection(modes)


def _check_setting_scope(row, flags):
    """Some RAC builds omit scope IDs; never discard a conflicting one."""
    for scope in ("cluster", "server"):
        if scope in row and f"--{scope}=" + canonical_id(row[scope]) not in flags:
            raise SettingsError("SERVICE_SCOPE: unexpected setting identity")


_COUNTS = {
    "number-of-days-for-request-statistics-accumulation",
    "number-of-requests-to-change-access-speed",
    "number-of-days-before-data-transfer",
}
_PRIORITY = "service-data-write-servers-priority"
_SPEED = "service-data-access-speed"
_SIZE = "max-service-data-size"
_SETTING_FIELDS = {"cluster": _COUNTS | {_PRIORITY}, "server": {_SIZE, _SPEED}}


def _valid_setting(key, value):
    if key == _SPEED:
        return value in ("high", "low")
    if key == _PRIORITY:
        return value in (
            "first-with-high-speed-data-access",
            "first-with-low-speed-data-access",
        )
    if key == _SIZE:
        return type(value) is int and 0 <= value <= 2**63 - 1
    return key in _COUNTS and type(value) is int and 1 <= value <= 2147483647


def _typed_settings(scope, row):
    """Only expose RAC values that round-trip through the public mutation schema."""
    result = {}
    for key, raw in row.items():
        if key not in _SETTING_FIELDS[scope]:
            continue
        value = raw
        if key in _COUNTS or key == _SIZE:
            if (
                not raw.isascii()
                or not raw.isdecimal()
                or len(raw) > 19
                or str(int(raw)) != raw
            ):
                raise SettingsError("SERVICE_SCHEMA: invalid numeric setting")
            value = int(raw)
        if not _valid_setting(key, value):
            raise SettingsError("SERVICE_SCHEMA: invalid setting")
        result[key] = value
    return result


def _setting_rows(data, flags):
    """Validate all modern identities before projecting a list or planning any edit."""
    scope = (
        "server" if any(flag.startswith("--server=") for flag in flags) else "cluster"
    )
    other = "cluster" if scope == "server" else "server"
    result = {}
    for row in data:
        _check_setting_scope(row, flags)
        if row.keys() & {
            "id",
            "uuid",
            "server-name",
            "cluster-name",
            "service-name",
            "infobase",
            "manager",
            "process",
            "session",
            "connection",
            "rule",
            "storage",
        } or any(k.endswith(("-id", "-uuid")) for k in row):
            raise SettingsError("SERVICE_SCOPE: unexpected setting identity")
        service = _text(row.get("service"))
        ib = _text(row.get("infobase-name"), empty=True)
        if (
            not service.isascii()
            or not service.isdecimal()
            or service.startswith("0")
            or row.get("active") not in ("yes", "no")
        ):
            raise SettingsError("SERVICE_SCHEMA: incomplete inventory")
        if row.keys() & _SETTING_FIELDS[other]:
            raise SettingsError("SERVICE_SCOPE: unexpected setting fields")
        for flag in ("scalability", "writing-new-data-prohibited"):
            if flag in row and row[flag] not in ("yes", "no"):
                raise SettingsError("SERVICE_SCHEMA: invalid setting flag")
        _typed_settings(scope, row)
        key = service, ib.casefold()
        if key in result:
            raise SettingsError("SERVICE_DUPLICATE: ambiguous service and infobase")
        # RAC can omit redundant scope metadata on a later read.
        result[key] = {k: v for k, v in row.items() if k not in ("cluster", "server")}
    return result


def _legacy_server_settings(client, flags):
    data, _ = rows(client.run(["service-setting", "list", *flags]), "setting")
    allowed = {
        "setting",
        "service-name",
        "infobase-name",
        "service-data-dir",
        "active",
        "cluster",
        "server",
    }
    seen = set()
    for row in data:
        if row.keys() - allowed or (
            "active" in row and row["active"] not in ("yes", "no")
        ):
            raise SettingsError("SERVICE_SCHEMA: unsupported legacy inventory")
        _check_setting_scope(row, flags)
        service = _text(row.get("service-name"))
        ib = _text(row.get("infobase-name"), empty=True)
        if any(c in service or c in ib for c in "/\\:="):
            raise SettingsError("SERVICE_SCHEMA: invalid legacy name")
        key = service.casefold(), ib.casefold()
        if key in seen:
            raise SettingsError("SERVICE_DUPLICATE: ambiguous service and infobase")
        seen.add(key)
    return public(_pick(data, "setting service-name infobase-name"))


def inventory(client, mode, cluster, scope, auth):
    flags = [_cluster(cluster)]
    if mode == "binary-data-storage":
        flags.append("--infobase=" + canonical_id(scope))
        key = "storage"
        fields = "storage name"
    elif mode in ("service-setting-server", "service-setting-cluster"):
        if mode == "service-setting-server":
            flags.append("--server=" + input_id(scope))
        elif scope is not None:
            raise InvocationError("SERVICE_SCOPE: unexpected server in cluster scope")
        key = "setting"
        fields = "setting service infobase-name active scalability service-data-write-servers-priority max-service-data-size writing-new-data-prohibited service-data-access-speed"
    else:
        raise SettingsError("Invalid inventory mode")
    flags.extend(client.auth(auth))
    try:
        output = client.run([mode, "list", *flags])
    except transport.CommandError as error:
        if not _legacy_server_supported(client, mode, error):
            raise
        return _legacy_server_settings(client, flags)
    data, _ = rows(output, key)
    if mode == "binary-data-storage":
        for row in data:
            for field, flag in zip(("cluster", "infobase"), flags[:2]):
                if field in row and f"--{field}=" + canonical_id(row[field]) != flag:
                    raise SettingsError("IB_SCOPE: unexpected binary storage identity")
    if key == "setting":
        data = _setting_rows(data, flags).values()
    return public(_pick(data, fields))
