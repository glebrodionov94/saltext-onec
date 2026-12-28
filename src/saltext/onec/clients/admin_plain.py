"""Administrator writes on qualified builds without list versions.

Only for a single administrative writer. Two matching reads are not CAS.
Unversioned writes never support the read-only role.
"""

from saltext.onec.utils.errors import diagnostic, is_refusal
from saltext.onec.utils.parser import rows as parse
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _text

from .plain_build import qualified_build

_FIELDS = {"name", "descr", "auth", "os-user"}
_METHODS = {"pwd", "os", "pwd|os", "os|pwd", "pwd,os", "os,pwd"}


def _index(rows):
    result = {}
    for row in rows:
        if (
            set(row) != _FIELDS
            or row["auth"] not in _METHODS
            or ("os" in row["auth"]) != bool(row["os-user"])
        ):
            raise SettingsError("ADMIN_SCHEMA: unexpected baseline administrator")
        if row["os-user"]:
            _text(row["os-user"])
        result[_text(row["name"])] = row
    return result


def qualify(client, rows):
    if qualified_build(client) is None:
        raise SettingsError(
            "ADMIN_BUILD: unversioned writes require matching RAC and agent builds: "
            "Linux 8.3.27.1559 or Windows 8.5.1.1423"
        )
    _index(rows)


def _read(client, scope, flags):
    data, _ = parse(client.run([scope, "admin", "list", *flags]), "name")
    return _index(data)


def change(client, scope, flags, before, name, *, register=None, first_auth=None):
    """Never retry writes or accept a coincidental match after a failed command."""
    previous = _index(before)
    if _read(client, scope, flags) != previous:
        raise SettingsError(
            "RAC_VERSION_CONFLICT: administrator list changed before write"
        )
    verb = "remove" if register is None else "register"
    try:
        reply = client.run(
            [scope, "admin", verb, *flags, "--name=" + name, *(register or [])]
        )
    except (CommandError, SettingsError) as exc:
        if is_refusal(exc):
            raise type(exc)(diagnostic(exc)) from None
        reply = None
    # Do not offer future credentials to an open agent after an uncertain bootstrap.
    if first_auth is not None and (not isinstance(reply, str) or reply.strip()):
        raise CommandError(
            "ADMIN_UNCONFIRMED: inspect the first administrator; registration not repeated"
        )
    try:
        after = _read(client, scope, first_auth if first_auth is not None else flags)
    except (CommandError, SettingsError):
        raise CommandError(
            "ADMIN_UNCONFIRMED: inspect the administrator list before retrying"
        ) from None
    if (
        not isinstance(reply, str)
        or reply.strip()
        or {k: v for k, v in previous.items() if k != name}
        != {k: v for k, v in after.items() if k != name}
        or (name in after) != (register is not None)
    ):
        raise CommandError(
            "ADMIN_UNCONFIRMED: unexpected administrator change; write not repeated"
        )
    return after


def confirm_password(client, scope, flags, expected):
    try:
        if _read(client, scope, flags) == expected:
            return
    except (CommandError, SettingsError):
        pass
    raise CommandError(
        "ADMIN_UNCONFIRMED: registration observed but password access not confirmed"
    )
