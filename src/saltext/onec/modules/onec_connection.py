"""Inventory of 1C connections."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_connection"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(
    cluster, process=None, infobase=None, auth=None, profile=None, connection=None
):
    """List connections, optionally filtered by process and infobase UUIDs."""
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "connection", process=process, infobase=infobase
    )


def info(cluster, connection, auth=None, profile=None, rac_connection=None):
    """Return exactly one connection, verified by UUID."""
    profile = _bind(__opts__, profile, rac_connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).info(
        "connection", connection
    )


def disconnect(
    cluster,
    process,
    connection,
    infobase,
    confirm=None,
    auth=None,
    profile=None,
    rac_connection=None,
):
    """Disconnect one verified client. Repeat its lowercase connection UUID in confirm."""
    profile = _bind(__opts__, profile, rac_connection)
    with _writer(__opts__):
        return _Runtime(__opts__, __pillar__, cluster, auth, profile).disconnect(
            process, connection, infobase, confirm
        )
