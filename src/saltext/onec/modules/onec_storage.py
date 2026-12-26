"""Read-only binary data storage metadata."""

from saltext.onec.clients.inventory import inventory as _inventory
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.transport import bind as _bind

__opts__ = {}
__pillar__ = {}
__virtualname__ = "onec_storage"
__func_alias__ = {"list_": "list"}


def list_(cluster, infobase, auth=None, profile=None, connection=None):
    """List storage identifiers for the specified infobase. Never clear or restore."""
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "binary-data-storage",
        cluster,
        infobase,
        auth,
    )
