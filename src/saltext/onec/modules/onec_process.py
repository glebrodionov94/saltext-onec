"""Read-only working process inventory; no process shutdown."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_process"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, server=None, auth=None, profile=None, connection=None):
    """
    Return a list of working process dictionaries for the ``cluster`` UUID.

    Optionally filter by the working ``server`` UUID. RAC may omit the server
    UUID from the results even when filtering. A conflicting UUID fails;
    a missing one is not inferred. Set ``auth`` to a credential
    name in Pillar ``onec:credentials``.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_process.list cluster="$CLUSTER" server="$SERVER" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "process", server=server
    )


def info(cluster, process, auth=None, profile=None, connection=None):
    """
    Return one working process dictionary for the given cluster.

    Pass ``cluster`` and ``process`` as UUIDs. Use the UUID from
    ``onec_process.list``, not the OS process ID. A missing or mismatched
    process raises an error. Set ``auth`` to a credential name in Pillar
    ``onec:credentials``.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_process.info cluster="$CLUSTER" process="$PROCESS" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "process", process
    )
