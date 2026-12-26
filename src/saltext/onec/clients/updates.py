"""Bounded updates for exact RAC builds without object versions.

This is not compare-and-swap. Operators must serialize other writers. The
caller holds the local Salt writer lock, validates desired fields and gets
its initial raw detail via _one (only VersionFlagUnsupported permits plain).
"""

import re
import sys

from saltext.onec.utils.errors import WRITE_ERRORS, is_refusal
from saltext.onec.utils.parser import canonical_id, rows
from saltext.onec.utils.transport import CommandError, SettingsError

from .common import _options
from .plain_build import qualified_build

_WINDOWS = {
    "infobase": {"scheduled-jobs-deny", "sessions-deny", "descr"},
    "cluster": {"name", "expiration-timeout"},
    "server": {"connections-limit", "infobases-limit"},
}
_LINUX = {
    "infobase": {"scheduled-jobs-deny", "sessions-deny", "descr"},
    "cluster": {"name", "expiration-timeout", "load-balancing-mode"},
    "server": {
        "connections-limit",
        "infobases-limit",
        "safe-call-memory-limit",
        "temporary-allowed-total-memory-time-limit",
    },
}


def _mssql_binding(before):
    # Match the registration contract even for managed IB updates by UUID.
    name = before.get("db-name", "")
    return (
        before.get("dbms") == "MSSQLServer"
        and re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", before.get("db-server", "")
        )
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", name)
        and name.casefold() not in {"master", "model", "msdb", "tempdb"}
        and bool(before.get("db-user", "").strip())
    )


def _write_blocker(client, mode, before, cluster, changes):
    """Return a preview-only reason. Contradictions and RAC errors still fail."""
    if "cluster" in before and canonical_id(before["cluster"]) != canonical_id(cluster):
        raise SettingsError("RAC_IDENTITY_CONFLICT: unexpected cluster")
    if sys.platform == "win32":
        expected, allowed = "8.5.1.1423", _WINDOWS
    elif sys.platform == "linux":
        expected, allowed = "8.3.27.1559", _LINUX
    else:
        return "RAC_BUILD: unsupported platform for unversioned updates"
    if not changes.keys() <= allowed.get(mode, set()):
        return "RAC_UNSUPPORTED: unverified field in unversioned update"
    if mode == "infobase":
        if sys.platform == "win32":
            if not _mssql_binding(before):
                return (
                    "IB_SCOPE: auto requires a complete non-system MSSQLServer binding"
                )
        elif before.get("dbms", "").casefold() != "postgresql" or not all(
            before.get(k) for k in ("db-server", "db-name", "db-user")
        ):
            return "IB_SCOPE: auto requires a complete PostgreSQL binding"
    else:
        host = "host" if mode == "cluster" else "agent-host"
        ports = ("port",) if mode == "cluster" else ("agent-port", "cluster-port")
        if not before.get(host, "").strip() or not all(
            _valid_port(before.get(key, "")) for key in ports
        ):
            return "RAC_IDENTITY_CONFLICT: incomplete server endpoint"
    if qualified_build(client) != expected:
        return f"RAC_BUILD: auto requires matching RAC and agent {expected} on {sys.platform}"
    return None


def _valid_port(value):
    return (
        value.isascii()
        and value.isdecimal()
        and len(value) <= 5
        and 1 <= int(value) <= 65535
    )


def plain_update(client, mode, cluster, flags, write_auth, before, changes, test):
    """Perform at most one partial update, comparing all fields privately."""
    if before["data-version"] is not None:
        raise SettingsError("RAC_VERSION_REQUIRED: never discard a version")
    blocker = _write_blocker(client, mode, before, cluster, changes)
    if blocker is not None:
        if test:
            return {**changes, "plan_only": True}
        raise SettingsError(blocker)
    result = {**changes, "unversioned": True}
    if test:
        return result
    original = dict(before)
    del original["data-version"]
    patch = {key: delta["new"] for key, delta in changes.items()}

    def matches(expected):
        records, _ = rows(client.run([mode, "info", *flags]), mode)
        return records == [expected]

    if not matches(original):
        raise SettingsError(
            "RAC_VERSION_CONFLICT: snapshot changed before update; no write attempted"
        )
    # Neither a lost acknowledgement nor a concurrent matching change proves success.
    reason = ""
    try:
        reply = client.run([mode, "update", *flags, *write_auth, *_options(patch)])
    except (CommandError, SettingsError) as exc:
        code = str(exc).partition(":")[0]
        if is_refusal(exc) or code in WRITE_ERRORS:
            reason = code + "; "
        reply = None
    try:
        verified = matches({**original, **patch})
    except (CommandError, SettingsError):
        verified = False
    if not verified or not isinstance(reply, str) or reply.strip():
        raise CommandError(
            "RAC_UNCONFIRMED: "
            + reason
            + "inspect the object before retrying; update not repeated"
        )
    return result
