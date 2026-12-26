"""Read-only cluster manager inventory."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_manager"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List managers in the specified cluster."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory("manager")


def info(cluster, manager, auth=None, profile=None, connection=None):
    """Return exactly one manager, verified by UUID."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "manager", manager
    )
