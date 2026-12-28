"""License inventory via process or session --licenses."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_license"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(
    cluster,
    source="process",
    process=None,
    server=None,
    session=None,
    infobase=None,
    auth=None,
    profile=None,
    connection=None,
):
    """
    Return a list of license records reported by RAC for the ``cluster`` UUID.

    With ``source=process`` (default), filter by ``process`` or ``server``.
    With ``source=session``, filter by ``session`` or ``infobase``. Supply at
    most one filter UUID. ``auth`` names a credential in Pillar ``onec:credentials``.
    Repeated owners are preserved; a nil owner is invalid. If the parent UUID
    is absent, scope relies on the RAC filter. Explicit conflicts fail.
    The result omits keys and serial numbers. An empty list does not mean that
    no licenses are installed.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_license.list cluster="$CLUSTER" source=session infobase="$IB" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).licenses(
        source, process, server, session, infobase
    )
