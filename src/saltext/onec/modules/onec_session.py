"""1C session execution functions."""

from saltext.onec.clients import session as _session
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import _text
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
    """List sessions, optionally scoped to a verified IB."""
    profile = _bind(__opts__, profile, connection)
    filters = {
        key: _text(value, empty=key == "user-name")
        for key, value in [("user-name", user_name), ("host", host), ("app-id", app_id)]
        if value is not None
    }
    rows = _session.sessions(_client(profile), cluster, infobase, auth)
    if infobase is not None and any(
        r.get("infobase", "").lower() != infobase.lower() for r in rows
    ):
        raise _Invalid("SESSION_CONFLICT: unexpected infobase")
    return _public(
        [row for row in rows if all(row.get(k) == v for k, v in filters.items())]
    )


def info(cluster, session, auth=None, profile=None, connection=None):
    """Fetch only the requested session UUID and selected fields."""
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
    """One identified interactive session only, with explicit confirmation."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        if confirm != session:
            raise _Invalid("Confirm exact session UUID")
        client = _client(profile)
        sid = _id(session)
        return _session.terminate_session(
            client, cluster, sid, confirm, auth, infobase, error_message
        )
