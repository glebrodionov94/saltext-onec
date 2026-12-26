"""Read-only binary data storage metadata."""

from saltext.onec.clients.inventory import inventory as _inventory
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.transport import bind as _bind

__opts__ = {}
__pillar__ = {}
__virtualname__ = "onec_storage"
__func_alias__ = {"list_": "list"}


def list_(cluster, infobase, auth=None, profile=None, connection=None):
    """List binary data stores for one infobase.

    Specify ``cluster`` and ``infobase`` by UUID. ``auth`` names a cluster
    credential in Pillar. Return storage identifiers and available names without
    paths. This read-only call never clears or restores data.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_storage.list cluster=11111111-1111-4111-8111-111111111111 infobase=33333333-3333-4333-8333-333333333333 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "binary-data-storage",
        cluster,
        infobase,
        auth,
    )
