"""Conservative cluster membership changes. Never infer a destructive target."""

from saltext.onec.utils.errors import InvocationError, is_refusal
from saltext.onec.utils.parser import created_id, rows
from saltext.onec.utils.transport import CommandError, SettingsError
from saltext.onec.utils.validation import _test, input_id

from .common import _cluster, _named, _remove_once
from .infobase import infobases
from .servers import _input_text, _ref
from .settings import servers
from .workload import _agent_call as _agent_call
from .workload import snapshot


def _inventory(client):
    info = rows(client.run(["cluster", "list"]), "cluster")[0]
    for r in info:
        port = r.get("port", "")
        if (
            not r.get("host")
            or not port.isascii()
            or not port.isdecimal()
            or len(port) > 5
            or not 1 <= int(port) <= 65535
        ):
            raise SettingsError("CLUSTER_INVENTORY: incomplete endpoint")
    return info


def _match(client, name, host, port):
    data = _inventory(client)
    found = _named(data, name)
    addresses = [
        r
        for r in data
        if r["host"].casefold() == host.casefold() and int(r["port"]) == port
    ]
    if addresses != ([found] if found else []):
        raise SettingsError("CLUSTER_CONFLICT: cluster name and endpoint do not match")
    return found


def ensure(client, name, host, port, agent_auth=None, test=True):
    _test(test)
    _input_text(name)
    _input_text(host)
    _ref(agent_auth)
    if type(port) is not int or not 1 <= port <= 65535:
        raise InvocationError("CLUSTER_PORT: expected integer 1..65535")
    if _match(client, name, host, port):
        return {}
    args = [
        "cluster",
        "insert",
        "--host=" + host,
        "--port=" + str(port),
        "--name=" + name,
        *client.auth(agent_auth, "agent"),
    ]
    change = {"created": name, "host": host, "port": port}
    if test:
        return change
    ack = None
    try:
        out = client.run(args)
    except CommandError as exc:
        if is_refusal(exc):
            raise
        change["reconciled_after_error"] = True
    else:
        ack = created_id(out, "cluster")
    actual = _match(client, name, host, port)
    if not actual or (ack and actual["cluster"] != ack):
        raise CommandError(
            "CLUSTER_UNCONFIRMED: verify actual registrations before retrying"
        )
    return dict(change, cluster=actual["cluster"])


def remove(client, name, cluster, confirm, auth=None, test=True):
    _test(test)
    _input_text(name)
    _ref(auth)
    if input_id(cluster) != confirm:
        raise InvocationError("CONFIRM_REQUIRED: repeat canonical cluster UUID")
    data = _inventory(client)
    found = _named(data, name)
    if not found and not any(r["cluster"] == confirm for r in data):
        return {}
    if not found or found["cluster"] != confirm or len(data) < 2:
        raise SettingsError("CLUSTER_PROTECTED: last cluster or mismatched UUID/name")
    if infobases(client, cluster, auth):
        raise SettingsError("CLUSTER_NOT_EMPTY: registered infobases")
    flags = [_cluster(cluster), *client.auth(auth)]
    workers = servers(client, cluster, auth)
    if len(workers) != 1 or workers[0].get("using") != "main":
        raise SettingsError("CLUSTER_PROTECTED: distributed or incomplete inventory")
    uid = workers[0]["server"]
    report = snapshot(client, flags, uid, {uid: workers[0]}, cluster_wide=True)
    if report["unknown"] or report["idle"] is not True:
        raise SettingsError("CLUSTER_BUSY: active or unknown workload")
    if servers(client, cluster, auth) != workers:
        raise SettingsError("CLUSTER_CONFLICT: server inventory changed")
    if _inventory(client) != data:
        raise SettingsError("CLUSTER_CONFLICT: inventory changed")
    result = {"removed": confirm}
    if test:
        return result
    result.update(_remove_once(client, ["cluster", "remove", *flags]))
    after = _inventory(client)
    if (
        not after
        or _named(after, name)
        or {r["cluster"] for r in after} != {r["cluster"] for r in data} - {confirm}
    ):
        raise CommandError(
            "CLUSTER_UNCONFIRMED: inventory change could not be verified"
        )
    return result
