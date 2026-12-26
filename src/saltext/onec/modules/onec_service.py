"""Read-only manager service inventory."""

from saltext.onec.clients.inventory import inventory as _inventory
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_service"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List manager services, including those without an assigned manager."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory("service")


def cluster_settings(cluster, auth=None, profile=None, connection=None):
    """List cluster-wide service settings."""
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "service-setting-cluster",
        cluster,
        None,
        auth,
    )


def server_settings(cluster, server, auth=None, profile=None, connection=None):
    """List working server service settings."""
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "service-setting-server",
        cluster,
        server,
        auth,
    )
