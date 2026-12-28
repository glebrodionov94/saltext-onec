"""1C agent execution functions."""

from saltext.onec.clients.common import _diff, _verified_change
from saltext.onec.clients.common import _options as _flags
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.clients.servers import _ref
from saltext.onec.clients.settings import _number
from saltext.onec.utils.discovery import VERSION as _VERSION
from saltext.onec.utils.errors import InvocationError as _InvocationError
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import _blocks
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import _test
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_agent"
__opts__ = {}
__pillar__ = {}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


_ALLOWED = {
    "max-unsuccessful-agent-user-auth-attempts-count",
    "agent-user-auth-lock-duration",
}


def _read(client, auth):
    records = list(
        _blocks(client.run(["agent", "info", *client.auth(_ref(auth), "agent")]))
    )
    if len(records) != 1 or not records[0].get("host") or not records[0].get("port"):
        raise _Invalid("AGENT_INVENTORY: incomplete response")
    if not 1 <= _number(records[0]["port"]) <= 65535:
        raise _Invalid("AGENT_INVENTORY: invalid port")
    row = {
        k: v for k, v in records[0].items() if k in _ALLOWED or k in ("host", "port")
    }
    spec = {key: _number(value) for key, value in row.items() if key in _ALLOWED}
    if any(not 1 <= value <= 2147483647 for value in spec.values()):
        raise _Invalid("AGENT_INVENTORY: invalid limit")
    return dict(row, settings=spec)


def info(auth=None, profile=None, connection=None):
    """Read the remote agent endpoint and authentication limits.

    Select a trusted RAS with ``profile`` or ``connection``, not both. ``auth``
    names an agent credential in Pillar. Returns a mapping with the host, port
    and available limits. Reuse nonempty ``settings`` as integer update input.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_agent.info profile=primary auth=agent_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _public(_read(_client(profile), auth))


def version(auth=None, profile=None, connection=None):
    """Return the remote agent version as a string, not the local RAC version.

    Use ``profile`` or ``connection`` to select a trusted RAS and ``auth`` to
    reference an agent credential in Pillar. Unexpected version output raises an
    error.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_agent.version profile=primary auth=agent_reader
    """
    profile = _bind(__opts__, profile, connection)
    client = _client(profile)
    value = client.run(["agent", "version", *client.auth(_ref(auth), "agent")]).strip()
    if not _VERSION.fullmatch(value):
        raise _Invalid("VERSION_INVALID: unexpected agent version")
    return value


def update(settings, auth=None, profile=None, test=True, connection=None):
    """Change only the specified agent authentication limits.

    In ``settings``, supply positive integers for
    ``agent_user_auth_lock_duration`` or
    ``max_unsuccessful_agent_user_auth_attempts_count`` or both. ``auth`` names
    an agent administrator in Pillar.

    Returns old and new values by setting, or ``{}`` if unchanged. Review the
    lockout policy with ``test=True`` before allowing a write.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_agent.update settings='{"max_unsuccessful_agent_user_auth_attempts_count":5}' auth=agent_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        _test(test)
        spec = _options(settings)
        if (
            not spec
            or set(spec) - _ALLOWED
            or any(
                type(v) is not int or not 1 <= v <= 2147483647 for v in spec.values()
            )
        ):
            raise _InvocationError(
                "AGENT_INVALID: expected known positive integer settings"
            )
        client = _client(profile)
        current = _read(client, auth)
        wanted = {k: str(v) for k, v in spec.items()}
        changes = _diff(current, wanted)
        if changes and not test:
            args = [
                "agent",
                "update",
                *client.auth(_ref(auth), "agent"),
                *_flags({k: wanted[k] for k in changes}),
            ]
            if _read(client, auth) != current:
                raise _Invalid("AGENT_CONFLICT: agent settings changed")

            def readback():
                actual = _read(client, auth)
                if any(actual[key] != current[key] for key in ("host", "port")):
                    raise _Invalid("RAC_IDENTITY_CONFLICT: agent endpoint changed")
                return actual

            changes.update(
                _verified_change(client, args, readback, wanted, before=current)
            )
        return _public(changes)
