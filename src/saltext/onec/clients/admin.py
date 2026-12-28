"""Internal RAC admin operations; client is bound by the caller."""

import re

from saltext.onec.utils.errors import (
    InvocationError,
    PartialChangeError,
    diagnostic,
    is_refusal,
)
from saltext.onec.utils.parser import canonical_id
from saltext.onec.utils.transport import CommandError as _Failed
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.validation import _test, _text, input_id
from saltext.onec.utils.validation import write_policy as _policy

from . import admin_plain
from .common import _cluster, _named, _pick, _remove_once, _snapshot, _version


def _input_text(value):
    try:
        return _text(value)
    except _Invalid:
        raise InvocationError("INPUT_INVALID: Invalid RAC string") from None


def _reference(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise InvocationError("CREDENTIAL_INVALID: expected a Pillar reference")
    return value


def _admins(client, cluster, ref, *, allow_plain=False):
    scope = "agent" if cluster is None else "cluster"
    if cluster is not None:
        cluster = input_id(cluster)
    flags = [] if cluster is None else [_cluster(cluster)]
    if ref is not None:
        _reference(ref)
    flags += client.auth(ref, scope)
    try:
        rows, v = _snapshot(
            client,
            [scope, "admin", "list", *flags],
            "name",
            "trailer",
            allow_plain=allow_plain,
        )
    except (_Failed, _Invalid) as exc:
        raise type(exc)(diagnostic(exc)) from None
    for row in rows:
        if "cluster" in row and cluster is not None:
            row["cluster"] = canonical_id(row["cluster"])
        if (
            row.get("scope", scope) != scope
            or ("cluster" in row and (cluster is None or row["cluster"] != cluster))
            or any(
                key in row and row[key] not in ("yes", "no")
                for key in ("read-only", "password-auth-from-localhost-only")
            )
            or ("auth" in row and not _methods(row))
        ):
            raise _Invalid("ADMIN_SCHEMA: inconsistent administrator inventory")
    return rows, v, flags


def _peers(rows, name):
    """Versioned lists have unique names but no stable ordering."""
    return {row["name"]: row for row in rows if row["name"] != name}


def _methods(row):
    """Accept either RAC delimiter, never mixed or duplicated methods."""
    value = row.get("auth", "")
    methods = value.split("|" if "|" in value else ",")
    tokens = frozenset(methods)
    if len(tokens) != len(methods) or not tokens <= {"pwd", "os", "public-key"}:
        return frozenset()
    return tokens


def _other_writer(client, rows, ref, name, *, plain=False):
    if not ref:
        return False
    caller = client.credentials(ref)[0]
    return caller.casefold() != name.casefold() and any(
        row["name"] == caller
        and (plain or row.get("read-only") == "no")
        and "pwd" in _methods(row)
        for row in rows
    )


def _readback(client, cluster, ref, name, *, ack_version=None):
    try:
        rows, version, _ = _admins(client, cluster, ref)
        if ack_version is not None and version != ack_version:
            raise _Failed("ADMIN_UNCONFIRMED: registration version mismatch")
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
    read_only=None,
    os_user=None,
    write_policy="auto",
    auth_methods=None,
):
    """Ensure a compatible administrator exists; do not rotate credentials."""
    scope = "agent" if cluster is None else "cluster"
    _policy(write_policy, test)
    _input_text(name)
    _test(bootstrap)
    if cluster is not None:
        input_id(cluster)
    if auth is not None:
        _reference(auth)
    if read_only is not None:
        _test(read_only)
    access = "yes" if read_only else "no"
    if scope == "cluster" and read_only:
        raise InvocationError(
            "READ_ONLY_UNVERIFIED: RAC does not reliably preserve cluster read-only; registration blocked"
        )
    if bootstrap and read_only:
        raise InvocationError("INPUT_INVALID: Refusing read-only first administrator")
    if auth_methods is None:
        auth_methods = ["pwd"] if os_user is None else ["os"]
    if (
        not isinstance(auth_methods, list)
        or not auth_methods
        or any(m not in ("pwd", "os") for m in auth_methods)
        or len(set(auth_methods)) != len(auth_methods)
    ):
        raise InvocationError(
            "ADMIN_METHOD: use a nonempty list of distinct pwd and/or os methods"
        )
    methods = frozenset(auth_methods)
    if ("pwd" in methods) != (credential is not None) or ("os" in methods) != (
        os_user is not None
    ):
        raise InvocationError(
            "ADMIN_METHOD: credential and os_user must match the requested methods"
        )
    if bootstrap and methods != {"pwd"}:
        raise InvocationError(
            "ADMIN_METHOD: Use a distinct OS administrator after password bootstrap"
        )
    identity = ["--auth=" + ",".join(m for m in ("pwd", "os") if m in methods)]
    if credential is not None:
        user, pwd = client.credentials(_reference(credential))
        if user != name:
            raise InvocationError(
                "CREDENTIAL_INVALID: Credential must match requested administrator"
            )
        identity.append("--pwd=" + pwd)
    if os_user is not None:
        identity.append("--os-user=" + _input_text(os_user))

    def matches(row, *, created=False):
        return (
            row
            and _methods(row) == methods
            and (
                v is None
                or (read_only is None and not created and not bootstrap)
                or row.get("read-only") == access
            )
            and (os_user is None or row.get("os-user", "") == os_user)
        )

    def load(ref):
        return _admins(client, cluster, ref, allow_plain=write_policy == "auto")

    ref = auth
    if bootstrap:
        if auth is not None:
            client.credentials(auth)
        try:
            rows, v, flags = load(None)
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
            rows, v, flags = load(ref)
            if not rows:
                raise _Invalid("Bootstrap requires a confirmed anonymous empty list")
    else:
        rows, v, flags = load(ref)
    if v is None:
        admin_plain.qualify(client, rows)
        if read_only:
            raise _Invalid(
                "RAC_UNSUPPORTED: read-only administrator access is unavailable on this build"
            )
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
    if rows and not _other_writer(client, rows, ref, name, plain=v is None):
        raise _Invalid("Existing writable administrator required")
    changes = {"added": name, "scope": scope}
    if v is None:
        changes["unversioned"] = True
        if not test:
            login = (
                ([_cluster(cluster)] if cluster is not None else [])
                + client.auth(credential, scope)
                if credential is not None
                else None
            )
            after = admin_plain.change(
                client,
                scope,
                flags,
                rows,
                name,
                register=identity,
                first_auth=login if not rows else None,
            )
            if not matches(after.get(name), created=True):
                raise _Failed("ADMIN_UNCONFIRMED: Administrator not confirmed")
            if rows and login is not None:
                try:
                    admin_plain.confirm_password(client, scope, login, after)
                except _Failed:
                    # The existing writer already read back the exact new row
                    # and unchanged peers; only password access is unproven.
                    raise PartialChangeError(
                        "ADMIN_UNCONFIRMED: registration observed but password access not confirmed",
                        {"added": name, "scope": scope, "unversioned": True},
                    ) from None
        return changes
    args = [
        scope,
        "admin",
        "register",
        *flags,
        "--name=" + name,
        *identity,
        "--read-only=" + access,
        _version(v),
    ]
    if not test:
        try:
            reply = client.run(args)
        except (_Failed, _Invalid) as exc:
            if isinstance(exc, _Invalid) or is_refusal(exc):
                raise type(exc)(diagnostic(exc)) from None
            reply = None
            changes["reconciled_after_error"] = True
        ack_version = None
        if not rows and (not isinstance(reply, str) or reply.strip()):
            # Native versioned RAC can acknowledge a register with a single new token.
            ack = (
                re.fullmatch(
                    r"[ \t\r\n]*data-version[ \t]*:[ \t]*([a-fA-F0-9]{1,256})[ \t\r\n]*",
                    reply,
                )
                if isinstance(reply, str)
                else None
            )
            if not ack or ack[1].casefold() == v.casefold():
                raise _Failed(
                    "ADMIN_UNCONFIRMED: inspect the first administrator; registration not repeated"
                )
            ack_version = ack[1]
        after, found = _readback(
            client, cluster, ref if rows else credential, name, ack_version=ack_version
        )
        if not matches(found, created=True) or _peers(after, name) != _peers(
            rows, name
        ):
            raise _Failed("ADMIN_UNCONFIRMED: Administrator not confirmed")
    return changes


def admin_absent(client, name, cluster=None, auth=None, test=True, write_policy="auto"):
    """Remove a different administrator; protect the last writer and caller."""
    scope = "agent" if cluster is None else "cluster"
    _policy(write_policy, test)
    _input_text(name)
    rows, v, flags = _admins(client, cluster, auth, allow_plain=write_policy == "auto")
    if v is None:
        admin_plain.qualify(client, rows)
    if not _named(rows, name):
        return {}
    if not _other_writer(client, rows, auth, name, plain=v is None):
        raise _Invalid("Refusing to remove current or last writable administrator")
    if v is None:
        if not test:
            admin_plain.change(client, scope, flags, rows, name)
        return {"removed": name, "scope": scope, "unversioned": True}
    if not test:
        try:
            status = _remove_once(
                client,
                [scope, "admin", "remove", *flags, "--name=" + name, _version(v)],
            )
        except (_Failed, _Invalid) as exc:
            raise type(exc)(diagnostic(exc)) from None
        remaining, found = _readback(client, cluster, auth, name)
        if found or _peers(remaining, name) != _peers(rows, name):
            raise _Failed("ADMIN_UNCONFIRMED: Administrator removal not confirmed")
    return {"removed": name, "scope": scope, **({} if test else status)}
