"""Read-only cluster manager inventory."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_manager"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """
    Return a list of manager dictionaries for the ``cluster`` UUID.

    Use a trusted ``profile`` or ``connection`` mapping, not both. Set ``auth``
    to a credential name in Pillar ``onec:credentials``. Use the returned
    ``manager`` UUID, not the PID, for detail queries. Duplicate identities
    or a conflicting cluster invalidate the entire reply.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_manager.list cluster="$CLUSTER" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory("manager")


def info(cluster, manager, auth=None, profile=None, connection=None):
    """
    Return one manager dictionary for the given ``cluster`` and ``manager`` UUIDs.

    Use the UUID from ``onec_manager.list``, not the OS process ID. A missing
    or mismatched manager raises an error. Set ``auth`` to a credential name
    in Pillar ``onec:credentials``.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_manager.info cluster="$CLUSTER" manager="$MANAGER" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "manager", manager
    )
