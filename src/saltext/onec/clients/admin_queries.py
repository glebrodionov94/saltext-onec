"""Read-only RAC administrator queries for a caller-bound client."""

from saltext.onec.utils.capabilities import commands
from saltext.onec.utils.discovery import VERSION
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _text

from . import admin
from .common import _named


def _lookup(client, name, cluster, auth):
    admin._input_text(name)
    return _named(admin.admins(client, cluster=cluster, auth=auth), name)


def info(client, name, cluster=None, auth=None):
    """Return the exact administrator using the inventory's native safe fields."""
    row = _lookup(client, name, cluster, auth)
    if row is None:
        raise SettingsError("ADMIN_NOT_FOUND: administrator not found")
    return row


def exists(client, name, cluster=None, auth=None):
    """Return False only for a confirmed absence."""
    return _lookup(client, name, cluster, auth) is not None


_UNCONFIRMED = "ADMIN_UNCONFIRMED: could not verify administrator password access"


def verify(client, auth, cluster=None):
    """Prove password access only after the same list rejects anonymous access."""
    try:
        name, password = client.credentials(admin._reference(auth))
        _text(name)
        if not isinstance(password, str) or not password:
            raise SettingsError("Empty password")
    except (SettingsError, CommandError):
        raise SettingsError(
            "CREDENTIAL_INVALID: expected administrator credentials"
        ) from None

    scope = "AGENT" if cluster is None else "CLUSTER"
    denied = {"RAC_AUTH", "RAC_AUTH_" + scope}
    try:
        admin.admins(client, cluster=cluster, auth=None)
    except CommandError as exc:
        if str(exc).partition(":")[0] not in denied:
            raise SettingsError(_UNCONFIRMED) from None
    except SettingsError:
        raise SettingsError(_UNCONFIRMED) from None
    else:
        raise SettingsError(
            "ADMIN_UNPROTECTED: anonymous administrator list is accessible"
        )

    try:
        row = _lookup(client, name, cluster, auth)
    except CommandError as exc:
        if str(exc).partition(":")[0] in denied:
            return False
        raise SettingsError(_UNCONFIRMED) from None
    except SettingsError:
        raise SettingsError(_UNCONFIRMED) from None
    if row is None or "pwd" not in admin._methods(row):
        raise SettingsError(_UNCONFIRMED)
    return True


def capabilities(client, scope):
    """Report local RAC options, not remote support or authorization."""
    if scope not in ("agent", "cluster"):
        raise InvocationError("SCOPE_INVALID: expected agent or cluster")
    version = client.run(["--version"]).strip()
    if not VERSION.fullmatch(version):
        raise CommandError("VERSION_INVALID: unexpected RAC version output")
    options = commands(client.local_help(scope), scope)
    if not {"admin list", "admin register", "admin remove"} <= options.keys():
        raise SettingsError("RAC_HELP: incomplete administrator commands")
    register = options["admin register"]
    return {
        "scope": scope,
        "rac_version": version,
        "data_version": (
            "get-data-version" in options["admin list"]
            and "data-version" in register
            and "data-version" in options["admin remove"]
        ),
        "password": "pwd" in register,
        "os_auth": "os-user" in register,
        "read_only": "read-only" in register,
        "public_key": "public-key" in register,
        "password_auth_from_localhost_only": "password-auth-from-localhost-only"
        in register,
    }
