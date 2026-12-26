"""Read-only working process inventory; no process shutdown."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind

__virtualname__ = "onec_process"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, server=None, auth=None, profile=None, connection=None):
    """List working processes, optionally for one server UUID."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "process", server=server
    )


def info(cluster, process, auth=None, profile=None, connection=None):
    """Return exactly one process, verified by UUID."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "process", process
    )
