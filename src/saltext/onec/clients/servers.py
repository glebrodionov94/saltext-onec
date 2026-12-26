"""Guarded working-server registration and lifecycle via a single RAC client."""

import re
import time
from ipaddress import IPv4Address

from saltext.onec.clients.workload import snapshot as _snapshot
from saltext.onec.utils.errors import is_refusal
from saltext.onec.utils.normalization import options
from saltext.onec.utils.parser import canonical_id as _uuid
from saltext.onec.utils.parser import created_id, rows
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, _text


def _agent(host, port, span):
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if len(_text(host)) > 253 or not all(
        re.fullmatch(label, s) for s in host.split(".")
    ):
        raise SettingsError("Invalid agent hostname")
    if re.fullmatch(r"[0-9.]+", host):
        try:
            IPv4Address(host)
        except ValueError:
            raise SettingsError("Invalid IPv4 agent address") from None
    if type(port) is not int or not 1 <= port <= 65535:
        raise SettingsError("Invalid agent port")
    if not re.fullmatch(r"[1-9][0-9]{0,4}:[1-9][0-9]{0,4}", _text(span)):
        raise SettingsError("Expected one port range: min:max")
    lo, hi = map(int, span.split(":"))
    if not lo <= hi <= 65535 or lo <= port <= hi:
        raise SettingsError("Invalid or conflicting port range")
    return lo, hi


def _flags(client, cluster, auth, test):
    _test(test)
    return ["--cluster=" + _uuid(cluster), *client.auth(auth, scope="cluster")]


def _endpoint(row):
    return row["agent-host"].casefold(), int(row["agent-port"])


def _inventory(client, flags):
    result, _ = rows(client.run(["server", "list", *flags]), "server")
    if not result:
        raise SettingsError("Empty server inventory; cannot confirm cluster state")
    endpoints = set()
    for row in result:
        _uuid(row["server"])
        if "cluster" in row and "--cluster=" + _uuid(row["cluster"]) != flags[0]:
            raise SettingsError("SERVER_SCOPE: conflicting cluster")
        port = row.get("agent-port", "")
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port):
            raise SettingsError("Invalid inventory agent port")
        _agent(row.get("agent-host"), int(port), row.get("port-range"))
        if (
            row.get("using") not in ("main", "normal")
            or row.get("enabled") not in ("yes", "no")
            or not row.get("status")
            or _endpoint(row) in endpoints
        ):
            raise SettingsError("Incomplete or ambiguous server inventory")
        endpoints.add(_endpoint(row))
    return {row["server"]: row for row in result}


def _peers(inventory, target):
    return {uid: row for uid, row in inventory.items() if uid != target}


def _write(client, flags, action, args):
    # A timeout can follow a committed operation. Never retry a write.
    metadata = {}
    refusal = None
    try:
        reply = client.run(["server", action, *flags, *args])
    except CommandError as exc:
        if is_refusal(exc):
            refusal = exc
        metadata["reconciled_after_error"] = True
        reply = ""
    try:
        current = _inventory(client, flags)
    except (SettingsError, CommandError) as exc:
        raise CommandError("Server write outcome unknown; inspect inventory") from exc
    if refusal is not None:
        raise refusal
    return reply, current, metadata


def _settings(settings):
    result = {}
    for key, value in options({} if settings is None else settings).items():
        if key == "name":
            value = _text(value)
        elif key in ("connections-limit", "infobases-limit", "memory-limit"):
            if type(value) is not int or not 0 <= value <= 2147483647:
                raise SettingsError("Invalid server limit")
        elif key == "using" and value == "normal":
            pass
        else:
            raise SettingsError("Unsupported server creation setting")
        result[key] = str(value)
    return result


def _matches(row, desired):
    return _endpoint(row) == _endpoint(desired) and all(
        row.get(key) == value for key, value in desired.items() if key != "agent-host"
    )


def present(
    client,
    cluster,
    agent_host,
    agent_port,
    port_range,
    auth=None,
    settings=None,
    test=True,
):
    """Register a normal worker. Never update or change an existing role."""
    lo, hi = _agent(agent_host, agent_port, port_range)
    desired = {
        "agent-host": agent_host,
        "agent-port": str(agent_port),
        "port-range": port_range,
    }
    extra = _settings(settings)
    expected = {**desired, **extra}
    flags = _flags(client, cluster, auth, test)
    before = _inventory(client, flags)
    for row in before.values():
        if _endpoint(row) == _endpoint(desired):
            if row["status"] != "active":
                raise SettingsError(
                    "Registered agent is not active; inspect server status"
                )
            if not _matches(row, expected):
                raise SettingsError("Server settings conflict; use server_managed")
            return {}

    for row in before.values():
        if row["agent-host"].casefold() == agent_host.casefold():
            left, right = map(int, row["port-range"].split(":"))
            if (
                left <= agent_port <= right
                or lo <= int(row["agent-port"]) <= hi
                or max(left, lo) <= min(right, hi)
            ):
                raise SettingsError("Agent or worker port conflict on this host")

    metadata = {}
    desired.update({"using": "normal", **extra})
    if not test:
        args = [f"--{key}={value}" for key, value in desired.items()]
        reply, after, metadata = _write(client, flags, "insert", args)
        try:
            ack = created_id(reply, "server")
        except SettingsError as exc:
            raise CommandError("Invalid server registration acknowledgement") from exc
        matches = [uid for uid, row in after.items() if _matches(row, desired)]
        if (
            len(matches) != 1
            or matches[0] in before
            or _peers(after, matches[0]) != before
            or (ack and ack != matches[0])
        ):
            raise CommandError("Server registration not confirmed")
        uid = matches[0]
        # A registered worker may still be starting. Pin the observed UUID.
        for delay in (1, 2, 4):
            if after[uid]["status"] != "unavailable":
                break
            time.sleep(delay)
            after = _inventory(client, flags)
            if (
                uid not in after
                or not _matches(after[uid], desired)
                or _peers(after, uid) != before
            ):
                raise CommandError("Server registration changed during startup")
        if after[uid]["status"] != "active":
            raise CommandError(
                "Server registered but not active; inspect agent before retrying"
            )
        desired["server"] = uid
    return {"server": {"old": None, "new": desired}, **metadata}


class _TimedReads:
    def __init__(self, client, deadline):
        self.client = client
        self.deadline = deadline

    def run(self, args):
        if args[1] != "list":
            raise SettingsError("DRAIN_INVALID: inventory only")
        return self.client.run(args, deadline=self.deadline)


def _policy(wait, timeout, interval, scope):
    _test(wait)
    if scope not in ("cluster", "server"):
        raise SettingsError("DRAIN_INVALID: activity_scope must be cluster or server")
    if (
        type(timeout) is not int
        or not 1 <= timeout <= 3600
        or type(interval) is not int
        or not 1 <= interval <= 300
    ):
        raise SettingsError(
            "DRAIN_INVALID: integer timeout 1..3600 and interval 1..300 required"
        )


def _observe(client, flags, before, uid, *, cluster_wide=False):
    if uid not in before or before[uid]["status"] != "active":
        raise SettingsError("SERVER_UNAVAILABLE: need an active working server")
    report = _snapshot(client, flags, uid, before, cluster_wide=cluster_wide)
    if _inventory(client, flags) != before:
        raise SettingsError("Server inventory changed during preflight")
    return report


def _quiet(client, flags, before, uid, scope, wait, timeout, interval):
    if scope == "cluster" and not wait:
        return _cluster_idle(client, flags, before, uid)
    deadline = time.monotonic() + timeout if wait else None
    reader = _TimedReads(client, deadline) if wait else client
    while True:
        if wait and time.monotonic() >= deadline:
            raise SettingsError("DRAIN_TIMEOUT: idle state not confirmed")
        # Only a complete, stable snapshot can establish retryable activity.
        report = _observe(reader, flags, before, uid, cluster_wide=scope == "cluster")
        if report["unknown"]:
            raise SettingsError("WORKLOAD_UNKNOWN: cannot attribute activity")
        if wait:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SettingsError("DRAIN_TIMEOUT: idle check exceeded deadline")
        if report["idle"] is True:
            return report
        if not wait:
            raise SettingsError("SERVER_BUSY: worker still has activity")
        time.sleep(min(interval, remaining))


def workload(client, cluster, server, auth=None):
    uid = _uuid(server)
    flags = _flags(client, cluster, auth, True)
    return _observe(client, flags, _inventory(client, flags), uid)


def wait_idle(client, cluster, server, auth=None, drain_timeout=120, drain_interval=5):
    _policy(True, drain_timeout, drain_interval, "server")
    uid = _uuid(server)
    flags = _flags(client, cluster, auth, True)
    return _quiet(
        client,
        flags,
        _inventory(client, flags),
        uid,
        "server",
        True,
        drain_timeout,
        drain_interval,
    )


def _guard(client, flags, before, uid, scope, wait, timeout, interval):
    row = before[uid]
    if row["using"] != "normal" or row["status"] != "active":
        raise SettingsError("Only an active normal worker can be disabled or removed")
    if not any(
        item["using"] == "main"
        and item["status"] == "active"
        and item["enabled"] == "yes"
        for item in before.values()
    ):
        raise SettingsError("No other active, enabled main server")

    _quiet(client, flags, before, uid, scope, wait, timeout, interval)


def _cluster_idle(client, flags, before, uid):
    # The platform maintains AgentStandardCall on an otherwise empty cluster.
    # Account for each one by process UUID; unknown connections always block.
    from .clusters import _agent_call

    def internal_calls():
        if rows(client.run(["session", "list", *flags]), "session")[0]:
            raise SettingsError("Cluster sessions prevent this operation")
        calls = {}
        for conn in rows(client.run(["connection", "list", *flags]), "connection")[0]:
            if not _agent_call(conn) or conn.get("blocked-by-ls") != "0":
                raise SettingsError("Cluster connections prevent this operation")
            calls[_uuid(conn["connection"])] = _uuid(conn["process"])
        return calls

    calls = internal_calls()
    processes, _ = rows(
        client.run(["process", "list", *flags, "--server=" + uid]), "process"
    )
    for item in processes:
        pid = _uuid(item["process"])
        count = sum(owner == pid for owner in calls.values())
        if _uuid(item.get("server", uid)) != uid or item.get("connections") != str(
            count
        ):
            raise SettingsError("Worker process ownership or load is unsafe")
    if internal_calls() != calls:
        raise SettingsError("Connection inventory changed during preflight")
    if _inventory(client, flags) != before:
        raise SettingsError("Server inventory changed during preflight")


def _toggle(
    client,
    cluster,
    server,
    auth,
    test,
    desired,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
    expected_agent_host=None,
    expected_agent_port=None,
):
    _policy(wait_idle, drain_timeout, drain_interval, activity_scope)
    expected_endpoint = None
    if expected_agent_host is not None or expected_agent_port is not None:
        if (
            type(expected_agent_port) is not int
            or not 1 <= expected_agent_port <= 65535
        ):
            raise SettingsError(
                "Expected agent host and integer agent port (1-65535) together"
            )
        expected_endpoint = (_text(expected_agent_host).casefold(), expected_agent_port)
    uid = _uuid(server)
    flags = _flags(client, cluster, auth, test)
    before = _inventory(client, flags)
    if uid not in before:
        raise SettingsError("Server UUID not found")
    row = before[uid]
    endpoint = _endpoint(row)
    if expected_endpoint is not None and endpoint != expected_endpoint:
        raise SettingsError("RAC_IDENTITY_CONFLICT: unexpected server endpoint")
    if row["enabled"] == desired:
        return {}
    metadata = {}
    if desired == "no":
        _guard(
            client,
            flags,
            before,
            uid,
            activity_scope,
            wait_idle and not test,
            drain_timeout,
            drain_interval,
        )
    if not test:
        action = "enable" if desired == "yes" else "disable"
        _, after, metadata = _write(client, flags, action, ["--server=" + uid])
        result = after.get(uid)
        if (
            not result
            or _peers(after, uid) != _peers(before, uid)
            or _endpoint(result) != endpoint
            or result["using"] != row["using"]
            or result["enabled"] != desired
        ):
            raise CommandError("Server enabled state not confirmed")
    return {"enabled": {"old": row["enabled"], "new": desired}, **metadata}


def enabled(
    client,
    cluster,
    server,
    auth=None,
    test=True,
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Set the administrative flag, not the server role."""
    return _toggle(
        client,
        cluster,
        server,
        auth,
        test,
        "yes",
        expected_agent_host=expected_agent_host,
        expected_agent_port=expected_agent_port,
    )


def disabled(
    client,
    cluster,
    server,
    auth=None,
    test=True,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Disable an idle worker without terminating any workload."""
    return _toggle(
        client,
        cluster,
        server,
        auth,
        test,
        "no",
        wait_idle,
        drain_timeout,
        drain_interval,
        activity_scope,
        expected_agent_host=expected_agent_host,
        expected_agent_port=expected_agent_port,
    )


def absent(
    client,
    cluster,
    server,
    confirm,
    auth=None,
    test=True,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Remove only the explicitly confirmed UUID, never a replacement at its address."""
    uid = _uuid(server)
    _policy(wait_idle, drain_timeout, drain_interval, activity_scope)
    if _uuid(confirm) != uid:
        raise SettingsError("Removal confirmation must match server UUID")
    flags = _flags(client, cluster, auth, test)
    before = _inventory(client, flags)
    if uid not in before:
        return {}
    _guard(
        client,
        flags,
        before,
        uid,
        activity_scope,
        wait_idle and not test,
        drain_timeout,
        drain_interval,
    )
    metadata = {}
    if not test:
        _, after, metadata = _write(client, flags, "remove", ["--server=" + uid])
        if after != _peers(before, uid):
            raise CommandError("Server removal not confirmed; inspect inventory")
    return {"server": {"old": uid, "new": None}, **metadata}
