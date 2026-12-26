"""Read service settings and storage metadata without exposing paths or secrets."""

from saltext.onec.utils import capabilities, transport
from saltext.onec.utils.normalization import public
from saltext.onec.utils.parser import canonical_id, rows
from saltext.onec.utils.transport import SettingsError
from saltext.onec.utils.validation import _text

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
            flags.append("--server=" + canonical_id(scope))
        key = "setting"
        fields = "setting service infobase-name scalability service-data-write-servers-priority max-service-data-size writing-new-data-prohibited service-data-access-speed"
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
    if key == "setting":
        for row in data:
            _check_setting_scope(row, flags)
    return public(_pick(data, fields))
