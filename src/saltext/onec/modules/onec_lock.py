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
    """List locks with optional infobase, connection and session UUID filters."""
    profile = _bind(__opts__, profile, rac_connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "lock", infobase=infobase, connection=connection, session=session
    )
