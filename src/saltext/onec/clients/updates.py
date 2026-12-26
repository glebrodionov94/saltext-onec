"""Bounded updates for an exact RAC build without object versions.

This is not compare-and-swap. Operators must serialize other writers. The
caller holds the local Salt writer lock, validates desired fields and gets
its initial raw detail via _one (only VersionFlagUnsupported permits plain).
"""

import sys

from saltext.onec.utils.parser import canonical_id, rows
from saltext.onec.utils.transport import CommandError, SettingsError

from .common import _options

_BUILD = "8.3.27.1559"
_ALLOWED = {
    "infobase": {"scheduled-jobs-deny", "sessions-deny", "descr"},
    "cluster": {"name", "expiration-timeout", "load-balancing-mode"},
    "server": {
        "connections-limit",
        "infobases-limit",
        "safe-call-memory-limit",
        "temporary-allowed-total-memory-time-limit",
    },
}


def _write_blocker(client, mode, before, cluster, changes):
    """Return a preview-only reason. Contradictions and RAC errors still fail."""
    if "cluster" in before and canonical_id(before["cluster"]) != canonical_id(cluster):
        raise SettingsError("RAC_IDENTITY_CONFLICT: unexpected cluster")
    if not changes.keys() <= _ALLOWED[mode]:
        return "RAC_UNSUPPORTED: unverified field in unversioned update"
    if mode == "infobase":
        if before.get("dbms", "").casefold() != "postgresql" or not all(
            before.get(k) for k in ("db-server", "db-name", "db-user")
        ):
            return "IB_SCOPE: auto requires a complete PostgreSQL binding"
    else:
        host = "host" if mode == "cluster" else "agent-host"
        ports = ("port",) if mode == "cluster" else ("agent-port", "cluster-port")
        if not before.get(host) or not all(
            _valid_port(before.get(key, "")) for key in ports
        ):
            return "RAC_IDENTITY_CONFLICT: incomplete server endpoint"
    if (
        sys.platform != "linux"
        or client.run(["--version"]).strip() != _BUILD
        or client.run(["agent", "version"]).strip() != _BUILD
    ):
        return "RAC_BUILD: auto requires Linux RAC and agent 8.3.27.1559 for unversioned updates"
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
        if code in {
            "RAC_ACCESS_DENIED",
            "RAC_AUTH",
            "RAC_AUTH_AGENT",
            "RAC_AUTH_CLUSTER",
            "RAC_VERSION_CONFLICT",
            "RAC_LICENSE_REQUIRED",
            "RAC_UNSUPPORTED",
            "RAC_TIMEOUT",
            "RAS_UNAVAILABLE",
            "RAC_NOT_FOUND",
        }:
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
