"""Read-only 1C lock inventory."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_lock"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(
    cluster,
    infobase=None,
    connection=None,
    session=None,
    auth=None,
    profile=None,
    rac_connection=None,
):
    """
    List locks in the specified cluster without releasing them.

    Filter by ``infobase``, ``connection`` or ``session`` UUID. Use ``profile``
    or ``rac_connection`` for RAC settings. ``auth`` names a credential in
    Pillar ``onec:credentials``. The returned list of dictionaries preserves
    repeated locks and zero UUIDs for unassigned owners. If RAC omits the
    infobase, its filter is authoritative. Conflicting references fail.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_lock.list cluster="$CLUSTER" session="$SESSION" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, rac_connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "lock", infobase=infobase, connection=connection, session=session
    )
