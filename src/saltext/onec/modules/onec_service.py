"""Read-only manager service inventory."""

from saltext.onec.clients.inventory import inventory as _inventory
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import input_id as _input_id

__virtualname__ = "onec_service"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List manager services for a cluster UUID, not operating system services.

    Return service records with manager assignments and the ``main_only`` flag,
    including services without an assigned manager. ``auth`` names a cluster
    credential in Pillar. This is a read-only query.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service.list cluster=11111111-1111-4111-8111-111111111111 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, _input_id(cluster), auth, profile).inventory(
        "service"
    )


def cluster_settings(cluster, auth=None, profile=None, connection=None):
    """List stored service settings for a cluster UUID.

    Return setting IDs, service codes, infobase names and selected options without
    filesystem paths. ``auth`` names a Pillar credential. This does not activate
    settings. Use ``onec_service_setting.snapshot`` for the list version.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service.cluster_settings cluster=11111111-1111-4111-8111-111111111111 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "service-setting-cluster",
        cluster,
        None,
        auth,
    )


def server_settings(cluster, server, auth=None, profile=None, connection=None):
    """List service settings for one working server.

    Pass ``cluster`` and ``server`` UUIDs and a Pillar credential name in
    ``auth``. Return setting IDs and selected service and infobase fields without
    paths. Legacy RAC may return only IDs and names. This does not change or
    activate settings.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service.server_settings cluster=11111111-1111-4111-8111-111111111111 server=22222222-2222-4222-8222-222222222222 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _inventory(
        _Client(__opts__, __pillar__, profile),
        "service-setting-server",
        cluster,
        server,
        auth,
    )
