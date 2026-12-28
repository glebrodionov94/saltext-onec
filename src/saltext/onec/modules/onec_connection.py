"""Inventory of 1C connections."""

from saltext.onec.clients.runtime import Runtime as _Runtime
from saltext.onec.clients.runtime import confirmed_id as _confirmed_id
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import input_id as _input_id
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_connection"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(
    cluster, process=None, infobase=None, auth=None, profile=None, connection=None
):
    """
    Return a list of connection dictionaries for the ``cluster`` UUID.

    Filter by ``process`` UUID, ``infobase`` UUID or both. Use ``profile`` or a
    ``connection`` mapping for RAC settings. Set ``auth`` to a credential name
    in Pillar ``onec:credentials``.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_connection.list cluster="$CLUSTER" infobase="$IB" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _Runtime(__opts__, __pillar__, cluster, auth, profile).inventory(
        "connection", process=process, infobase=infobase
    )


def info(cluster, connection, auth=None, profile=None, rac_connection=None):
    """
    Return one connection dictionary after checking the requested UUID.

    Pass ``cluster`` and ``connection`` as UUIDs. Use ``rac_connection`` for
    RAC settings instead of a named ``profile``. Set ``auth`` to a credential
    name in Pillar ``onec:credentials``. A missing or mismatched connection
    raises an error.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_connection.info cluster="$CLUSTER" connection="$CONNECTION" profile=primary auth=cluster_reader
    """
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
    """
    Disconnect one verified interactive client from the specified cluster.

    There is no test mode: this disconnects the client immediately. Check
    ``list`` and ``info`` for the ``process``, ``infobase`` and ``connection``
    UUIDs. Repeat the connection UUID in ``confirm``. Use ``profile``
    or ``rac_connection`` for RAC settings and a Pillar ``onec:credentials``
    name for ``auth``.

    Return ``True`` only after a successful command and verified absence.
    A missing or protected target raises an error. Recheck before retrying.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_connection.disconnect cluster="$CLUSTER" process="$PROCESS" connection="$CONNECTION" infobase="$IB" confirm="$CONFIRM_CONNECTION" profile=lab auth=cluster_admin
    """
    profile = _bind(__opts__, profile, rac_connection)
    cluster, process, infobase = (
        _input_id(cluster),
        _input_id(process),
        _input_id(infobase),
    )
    connection = _confirmed_id(connection, confirm)
    with _writer(__opts__):
        return _Runtime(__opts__, __pillar__, cluster, auth, profile).disconnect(
            process, connection, infobase, connection
        )
