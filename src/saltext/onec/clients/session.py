"""Internal RAC session operations; client is bound by the caller."""

from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import reference_id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.validation import _text, input_id

from .common import _cluster, _pick
from .runtime import _check_activity, _integer, _remove_and_verify, confirmed_id

_PUBLIC = "session session-id infobase app-id host user-name started-at last-active-at"


def input_text(value, *, empty=False):
    try:
        return _text(value, empty=empty)
    except _Invalid:
        raise InvocationError("INPUT_INVALID: invalid session text") from None


def _session_fields(data, cluster, infobase=None):
    if any("cluster" in row and _id(row["cluster"]) != cluster for row in data):
        raise _Invalid("SESSION_CONFLICT: response belongs to another cluster")
    for row in data:
        _check_activity(row)
        for key in ("infobase", "process", "connection"):
            if row.get(key):
                row[key] = reference_id(row[key])
        if infobase is not None and row.get("infobase") != infobase:
            raise _Invalid("SESSION_CONFLICT: unexpected infobase")
    return _pick(data, _PUBLIC + " connection process")


def _inventory(client, cluster, infobase, auth):
    cluster = input_id(cluster)
    if infobase is not None:
        infobase = input_id(infobase)
    args = ["session", "list", _cluster(cluster), *client.auth(auth)]
    if infobase is not None:
        args.append("--infobase=" + infobase)
    data, _ = _rows(client.run(args), "session")
    return _session_fields(data, cluster, infobase)


def sessions(client, cluster, infobase=None, auth=None):
    """List session UUIDs, optionally filtered by infobase UUID."""
    return _pick(_inventory(client, cluster, infobase, auth), _PUBLIC)


def _detail(client, cluster, session, auth):
    cluster = input_id(cluster)
    sid = input_id(session)
    data, _ = _rows(
        client.run(
            [
                "session",
                "info",
                _cluster(cluster),
                "--session=" + sid,
                *client.auth(auth),
            ]
        ),
        "session",
    )
    if len(data) != 1 or data[0]["session"] != sid:
        raise _Invalid("SESSION_CONFLICT: unexpected session")
    return _session_fields(data, cluster)[0]


def session_info(client, cluster, session, auth=None):
    return _pick([_detail(client, cluster, session, auth)], _PUBLIC)[0]


def terminate_session(
    client, cluster, session, confirm=None, auth=None, infobase=None, error_message=None
):
    """Terminate one session only when confirm repeats the exact UUID."""
    sid = confirmed_id(session, confirm)

    ib = input_id(infobase) if infobase is not None else None
    message = (
        []
        if error_message is None
        else ["--error-message=" + input_text(error_message)]
    )

    def lookup():
        return next(
            (r for r in _inventory(client, cluster, None, auth) if r["session"] == sid),
            None,
        )

    match = lookup()
    if match is None:
        return False
    app = match.get("app-id", "")
    if not app.isascii() or app.casefold() not in (
        "1cv8",
        "1cv8c",
        "webclient",
        "designer",
        "1cv8s",
    ):
        raise _Invalid("Refusing to terminate a service or unidentified session")
    actual_ib = _id(match.get("infobase"))
    if ib is not None and actual_ib != ib:
        raise _Invalid("SESSION_CONFLICT: different infobase")
    if not _integer(match.get("session-id", "")):
        raise _Invalid("SESSION_CONFLICT: invalid session number")
    for key in ("connection", "process"):
        if key in match:
            _id(match[key])
    detail = _detail(client, cluster, sid, auth)
    if any(
        match.get(k) != detail.get(k)
        for k in (
            "session-id",
            "infobase",
            "host",
            "app-id",
            "user-name",
            "started-at",
            "connection",
            "process",
        )
    ):
        raise _Invalid("SESSION_CONFLICT: session changed during verification")
    return _remove_and_verify(
        client,
        [
            "session",
            "terminate",
            _cluster(cluster),
            "--session=" + sid,
            *message,
            *client.auth(auth),
        ],
        lookup,
    )
