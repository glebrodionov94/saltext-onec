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
    """Use a process or server for source=process; session or infobase for source=session."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).licenses(
        source, process, server, session, infobase
    )
