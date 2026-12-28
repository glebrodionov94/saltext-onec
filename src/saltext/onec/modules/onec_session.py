"""1C session execution functions."""

from saltext.onec.clients import session as _session
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import input_id as _input_id
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_session"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(
    cluster,
    infobase=None,
    auth=None,
    profile=None,
    user_name=None,
    host=None,
    app_id=None,
    connection=None,
):
    """
    Return a list of session dictionaries for the ``cluster`` UUID.

    Optionally restrict the query to an ``infobase`` UUID. The local filters
    ``user_name``, ``host`` and ``app_id`` must all match exactly when supplied.
    The ``session_id`` is decimal text, preserving leading zeros. Use the
    ``session`` UUID for detail requests. ``auth`` names a Pillar credential.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_session.list cluster="$CLUSTER" infobase="$IB" app_id=WebClient profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    filters = {
        key: _session.input_text(value, empty=key == "user-name")
        for key, value in [("user-name", user_name), ("host", host), ("app-id", app_id)]
        if value is not None
    }
    rows = _session.sessions(_client(profile), cluster, infobase, auth)
    return _public(
        [row for row in rows if all(row.get(k) == v for k, v in filters.items())]
    )


def info(cluster, session, auth=None, profile=None, connection=None):
    """
    Return one session dictionary after checking the requested UUID.

    Pass ``cluster`` and ``session`` as UUIDs, not the numeric session ID.
    Set ``auth`` to a credential name in Pillar ``onec:credentials``. A missing
    or mismatched session raises an error.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_session.info cluster="$CLUSTER" session="$SESSION" profile=primary auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _public(_session.session_info(_client(profile), cluster, session, auth))


def terminate(
    cluster,
    session,
    confirm=None,
    auth=None,
    profile=None,
    infobase=None,
    error_message=None,
    connection=None,
):
    """
    Terminate one verified interactive session in the specified cluster.

    There is no test mode: this ends the session immediately. Check ``list``
    and ``info`` first. Repeat the ``session`` UUID in ``confirm``
    and supply the expected ``infobase`` UUID to guard against a mismatch.
    ``error_message`` gives the reason, not advance notice. ``auth`` names a
    credential in Pillar ``onec:credentials``.

    Return ``False`` if initially absent or ``True`` after a successful command
    and verified absence. Recheck the session manually after an error.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_session.terminate cluster="$CLUSTER" session="$SESSION" infobase="$IB" confirm="$CONFIRM_SESSION" profile=lab auth=cluster_admin
    """
    profile = _bind(__opts__, profile, connection)
    cluster = _input_id(cluster)
    sid = _session.confirmed_id(session, confirm)
    if infobase is not None:
        infobase = _input_id(infobase)
    if error_message is not None:
        error_message = _session.input_text(error_message)
    with _writer(__opts__):
        client = _client(profile)
        return _session.terminate_session(
            client, cluster, sid, sid, auth, infobase, error_message
        )
