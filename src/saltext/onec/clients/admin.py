"""Internal RAC admin operations; client is bound by the caller."""

from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.validation import _test, _text

from .common import _cluster, _named, _pick, _remove_once, _snapshot, _version


def _admins(client, cluster, ref, *, allow_plain=False):
    scope = "agent" if cluster is None else "cluster"
    flags = [] if cluster is None else [_cluster(cluster)]
    flags += client.auth(ref, scope)
    rows, v = _snapshot(
        client,
        [scope, "admin", "list", *flags],
        "name",
        "trailer",
        allow_plain=allow_plain,
    )
    return rows, v, flags


def _peers(rows, name):
    """Versioned lists have unique names but no stable ordering."""
    return {row["name"]: row for row in rows if row["name"] != name}


def _other_writer(client, rows, ref, name):
    if not ref:
        return False
    caller = client.credentials(ref)[0].casefold()
    return caller != name.casefold() and any(
        row["name"].casefold() == caller
        and row.get("read-only") == "no"
        # Allow lists without auth, but never count explicit OS-only access.
        and ("auth" not in row or "pwd" in row["auth"].split(","))
        for row in rows
    )


def _readback(client, cluster, ref, name):
    try:
        rows, _, _ = _admins(client, cluster, ref)
        return rows, _named(rows, name)
    except (_Failed, _Invalid):
        raise _Failed(
            "ADMIN_UNCONFIRMED: inspect administrators before retrying"
        ) from None


def admins(client, cluster=None, auth=None):
    """List agent admins, or cluster admins when cluster is set."""
    return _pick(
        _admins(client, cluster, auth, allow_plain=True)[0],
        "name auth os-user read-only password-auth-from-localhost-only",
    )


def admin_present(
    client,
    name,
    credential,
    cluster=None,
    auth=None,
    bootstrap=False,
    test=True,
    read_only=False,
    os_user=None,
):
    """Ensure a password administrator exists. Never rotate existing credentials."""
    scope = "agent" if cluster is None else "cluster"
    _test(test)
    _text(name)
    access = "yes" if _test(read_only) else "no"
    if scope == "cluster" and read_only:
        raise _Invalid(
            "READ_ONLY_UNVERIFIED: RAC does not reliably preserve cluster read-only; registration blocked"
        )
    method = "pwd" if os_user is None else "os"
    if method == "pwd":
        user, pwd = client.credentials(credential)
        if user != name:
            raise _Invalid("Credential must match requested administrator")
        identity = "--pwd=" + pwd
    else:
        if credential is not None or bootstrap:
            raise _Invalid("Use a distinct OS administrator after password bootstrap")
        identity = "--os-user=" + _text(os_user)

    def matches(row):
        return (
            row
            and method in row.get("auth", "").split(",")
            and row.get("read-only") == access
            and (
                os_user is None
                or row.get("os-user", "").casefold() == os_user.casefold()
            )
        )

    ref = auth
    if _test(bootstrap):
        try:
            rows, v, flags = _admins(client, cluster, None)
            if rows:
                raise _Invalid("Unexpected anonymous non-empty admin list")
            ref = None
        except _Failed as exc:
            if str(exc).partition(":")[0] not in {
                "RAC_AUTH",
                "RAC_AUTH_" + scope.upper(),
            }:
                raise
            ref = auth if auth is not None else credential
            rows, v, flags = _admins(client, cluster, ref)
            if not rows:
                raise _Invalid("Bootstrap requires a confirmed anonymous empty list")
    else:
        rows, v, flags = _admins(client, cluster, ref)
    existing = _named(rows, name)
    if existing:
        if not matches(existing):
            raise _Invalid(
                "Refusing to overwrite an incompatible existing administrator"
            )
        return {}
    if not rows and read_only:
        raise _Invalid("Refusing read-only first administrator")
    if not rows and not bootstrap:
        raise _Invalid("Explicit bootstrap required for first administrator")
    if rows and not _other_writer(client, rows, ref, name):
        raise _Invalid("Existing writable administrator required")
    args = [
        scope,
        "admin",
        "register",
        *flags,
        "--name=" + name,
        "--auth=" + method,
        identity,
        "--read-only=" + access,
        _version(v),
    ]
    changes = {"added": name, "scope": scope}
    if not test:
        try:
            client.run(args)
        except _Failed:
            changes["reconciled_after_error"] = True
        after, found = _readback(client, cluster, ref if rows else credential, name)
        if not matches(found) or _peers(after, name) != _peers(rows, name):
            raise _Failed("ADMIN_UNCONFIRMED: Administrator not confirmed")
    return changes


def admin_absent(client, name, cluster=None, auth=None, test=True):
    """Remove a different administrator; protect the last writer and caller."""
    scope = "agent" if cluster is None else "cluster"
    rows, v, flags = _admins(client, cluster, auth)
    if not _named(rows, _text(name)):
        return {}
    if not _other_writer(client, rows, auth, name):
        raise _Invalid("Refusing to remove current or last writable administrator")
    if not _test(test):
        status = _remove_once(
            client,
            [scope, "admin", "remove", *flags, "--name=" + name, _version(v)],
        )
        remaining, found = _readback(client, cluster, auth, name)
        if found or _peers(remaining, name) != _peers(rows, name):
            raise _Failed("ADMIN_UNCONFIRMED: Administrator removal not confirmed")
    return {"removed": name, "scope": scope, **({} if test else status)}
