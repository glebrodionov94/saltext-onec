"""Private, fail-closed attribution of RAC activity to one working server."""

from collections import Counter

from saltext.onec.utils.parser import canonical_id, reference_id, rows
from saltext.onec.utils.transport import SettingsError

from .runtime import _check_activity, _integer


def _agent_call(row):
    # On a newly created empty 8.5 cluster the agent itself may briefly appear.
    try:
        canonical_id(row.get("process"))
    except SettingsError:
        return False
    return (
        row.get("application") == "AgentStandardCall"
        and row.get("conn-id") == "0"
        and row.get("session-number") == "0"
        and row.get("infobase") == "00000000-0000-0000-0000-000000000000"
    )


def _list(client, flags, kind, server=None):
    args = [kind, "list", *flags]
    if server is not None:
        args.append("--server=" + server)
    records, _ = rows(client.run(args), kind)
    cluster = canonical_id(flags[0].removeprefix("--cluster="))
    for row in records:
        if canonical_id(row.get("cluster", cluster)) != cluster:
            raise SettingsError("Workload inventory belongs to another cluster")
    return {row[kind]: row for row in records}


def _processes(client, flags, server=None):
    fields = ("connections", "sessions", "pid", "started-at", "running", "turned-on")
    processes = {}
    for pid, row in _list(client, flags, "process", server).items():
        owner = canonical_id(row["server"]) if "server" in row else server
        if server and owner != server:
            raise SettingsError("Filtered process belongs to another server")
        processes[pid] = (owner, {key: row[key] for key in fields if key in row})
    return processes


def _roster(client, flags, uid, inventory):
    full = _processes(client, flags)
    if not full:
        raise SettingsError("Empty cluster process inventory")
    # Some builds omit server entirely. Prove a disjoint, exhaustive partition
    # using the native UUID filter; absence in one view is not proof of ownership.
    legacy = any(owner is None for owner, _ in full.values())
    owners = {}
    metrics = {}
    if not legacy:
        for pid, (owner, data) in full.items():
            if owner != uid:
                owners[pid] = owner
                metrics[pid] = data
    for server in inventory if legacy else (uid,):
        for pid, (_, data) in _processes(client, flags, server).items():
            if (
                pid in owners
                or pid not in full
                or full[pid][0] not in (None, server)
                or data != full[pid][1]
            ):
                raise SettingsError("Inconsistent filtered process inventory")
            owners[pid] = server
            metrics[pid] = data
    if owners.keys() != full.keys() or not set(owners.values()) <= inventory.keys():
        raise SettingsError("Process ownership mismatch")
    if uid not in owners.values() and not any(
        inventory[owner].get("status") == "active"
        and inventory[owner].get("enabled") == "yes"
        and _integer(metrics[pid].get("pid", "0")) > 0
        and all(
            metrics[pid].get(key) in ("yes", "1") for key in ("running", "turned-on")
        )
        for pid, owner in owners.items()
    ):
        raise SettingsError("No healthy peer process confirmed")
    return owners, metrics


def _reference(value):
    if not value or value == "00000000-0000-0000-0000-000000000000":
        return None
    return canonical_id(value)


def _activity(client, flags, kind):
    records = _list(client, flags, kind)
    result = {}
    for key, row in records.items():
        _check_activity(row)
        item = {
            field: _reference(row.get(field))
            for field in ("process", "connection", "session")
        }
        if "server" in row:
            item["server"] = canonical_id(row["server"])
        if "infobase" in row:
            item["infobase"] = reference_id(row["infobase"])
        if "application" in row or "app-id" in row:
            item["application"] = row.get("application", row.get("app-id"))
        for field in (
            "conn-id",
            "session-id",
            "session-number",
            "blocked-by-ls",
            "blocked-by-dbms",
        ):
            if field in row:
                item["session-number" if field == "session-id" else field] = _integer(
                    row[field]
                )
        if kind == "connection":
            item["internal"] = (
                _agent_call(row)
                and row.get("blocked-by-ls") == "0"
                and row.get("blocked-by-dbms", "0") == "0"
                and row.get("user-name", "") == ""
                and not item["session"]
            )
        result[key] = item
    return result


def _check_owner(row, pid, owners):
    if pid not in owners or row.get("server", owners[pid]) != owners[pid]:
        raise SettingsError("Unverified workload owner")


def _count(uid, roster, connections, sessions, *, cluster_wide):
    owners, full = roster
    target = {pid for pid, server in owners.items() if cluster_wide or server == uid}
    counts, active = Counter(), Counter()
    internal = unknown = 0
    by_session = {}
    for cid, conn in connections.items():
        pid = conn["process"]
        _check_owner(conn, pid, owners)
        counts[pid] += 1
        if pid in target and conn["internal"]:
            internal += 1
        sid = conn["session"]
        if sid:
            if (
                sid not in sessions
                or sid in by_session
                or sessions[sid]["connection"] not in (None, cid)
            ):
                raise SettingsError("Inconsistent connection session")
            by_session[sid] = cid
    linked = set()
    for sid, row in sessions.items():
        pid, cid = row["process"], row["connection"] or by_session.get(sid)
        if cid:
            conn = connections.get(cid)
            if (
                cid in linked
                or not conn
                or conn["internal"]
                or conn["session"] not in (None, sid)
                or pid not in (None, conn["process"])
            ):
                raise SettingsError("Inconsistent session connection")
            for field in ("infobase", "session-number", "conn-id", "application"):
                if field in row and field in conn and row[field] != conn[field]:
                    raise SettingsError("Conflicting session metadata")
            linked.add(cid)
            # A reverse-only link cannot clear an otherwise unbound session.
            if row["connection"]:
                pid = conn["process"]
        if not pid:
            unknown += 1
            continue
        _check_owner(row, pid, owners)
        active[pid] += 1
    for pid, row in full.items():
        if row.get("connections") != str(counts[pid]) or row.get(
            "sessions", str(active[pid])
        ) != str(active[pid]):
            raise SettingsError("Process activity count mismatch")
    external = sum(counts[pid] for pid in target) - internal
    bound = sum(active[pid] for pid in target)
    return dict(
        server=uid,
        processes=len(target),
        sessions=bound,
        connections=external,
        internal_connections=internal,
        unknown=unknown,
        idle=not (bound or external or unknown),
    )


def snapshot(client, flags, uid, inventory, *, cluster_wide=False):
    """Return counts only; server inventory stability is checked by the caller."""
    cluster = canonical_id(flags[0].removeprefix("--cluster="))
    if uid not in inventory or any(
        canonical_id(row.get("server")) != server
        or canonical_id(row.get("cluster", cluster)) != cluster
        for server, row in inventory.items()
    ):
        raise SettingsError("Unexpected server inventory scope")
    roster = _roster(client, flags, uid, inventory)
    connections = _activity(client, flags, "connection")
    sessions = _activity(client, flags, "session")
    if (
        connections != _activity(client, flags, "connection")
        or sessions != _activity(client, flags, "session")
        or roster != _roster(client, flags, uid, inventory)
    ):
        raise SettingsError("Worker activity changed during preflight")
    return _count(uid, roster, connections, sessions, cluster_wide=cluster_wide)
