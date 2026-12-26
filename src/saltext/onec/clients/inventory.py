"""Read service settings and storage metadata without exposing paths or secrets."""

from saltext.onec.utils.normalization import public
from saltext.onec.utils.parser import canonical_id, rows
from saltext.onec.utils.transport import SettingsError

from .common import _cluster, _pick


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
    data, _ = rows(client.run([mode, "list", *flags, *client.auth(auth)]), key)
    return public(_pick(data, fields))
