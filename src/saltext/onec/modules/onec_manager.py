"""Read-only cluster manager inventory."""

from saltext.onec.clients.runtime import Runtime as _Runtime

__virtualname__ = "onec_manager"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None):
    """List managers in the specified cluster."""
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory("manager")


def info(cluster, manager, auth=None, profile=None):
    """Return exactly one manager, verified by UUID."""
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "manager", manager
    )
