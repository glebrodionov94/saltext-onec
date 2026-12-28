"""Read-only health of a single profile, agent and cluster. Does not log in to an IB."""

from saltext.onec.utils.discovery import VERSION as _VERSION
from saltext.onec.utils.errors import SaltCommandError as _SaltCommandError
from saltext.onec.utils.errors import SaltInputError as _SaltInputError
from saltext.onec.utils.errors import diagnostic as _diagnostic
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import SettingsError as _SettingsError
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import _test
from saltext.onec.utils.validation import input_id as _input_id
from saltext.onec.utils.writer import status as _status

__virtualname__ = "onec_health"
__opts__ = {}

__salt__ = {}
__context__ = {}


def _version(value):
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise _SettingsError("VERSION_INVALID: invalid tool version")
    return value


def _legacy_main(servers, uid, auth, profile):
    """Require unambiguous runtime evidence when legacy RAC omits both flags."""
    if len(servers) != 1:
        return False
    server = servers[0]
    if "status" in server or "enabled" in server:
        return False
    sid = _id(server["server"])
    host = server.get("agent_host", "").casefold()
    port = server.get("cluster_port")
    if not host or not port:
        return False
    info = __salt__["onec_cluster.info"](cluster=uid, profile=profile)
    if info.get("cluster") != uid or info.get("data_version", False) is not None:
        return False
    target = dict(cluster=uid, auth=auth, profile=profile)
    mains = [
        r for r in __salt__["onec_manager.list"](**target) if r.get("using") == "main"
    ]

    def live_here(row):
        return row.get("host", "").casefold() == host and row.get("pid", 0) > 0

    if (
        len(mains) != 1
        or not live_here(mains[0])
        or not 1 <= mains[0].get("port", 0) <= 65535
        or str(mains[0]["port"]) != port
    ):
        return False
    return any(
        live_here(row)
        and row.get("server", sid) == sid
        and row.get("running") is True
        and row.get("turned_on") is True
        for row in __salt__["onec_process.list"](**target)
    )


def check(
    cluster=None,
    auth=None,
    agent_auth=None,
    profile=None,
    require_same_version=False,
    connection=None,
):
    """Check RAC, the agent via RAS and an active central server.

    Omit the cluster UUID only for a single cluster. ``auth`` and ``agent_auth``
    name cluster and agent credentials in Pillar. Set
    ``require_same_version=True`` to require identical RAC and agent versions.
    Return ``healthy``, the check stage and available diagnostics. Failure sets
    the Salt return code to 1. Invalid selectors raise before probing. This
    does not test licensing or infobase login.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_health.check cluster=11111111-1111-4111-8111-111111111111 agent_auth=agent_root require_same_version=True auth=cluster_root
    """
    if cluster is not None:
        cluster = _input_id(cluster)
    _test(require_same_version)
    profile = _bind(__opts__, profile, connection)
    result = {"healthy": False, "stage": "local"}
    try:
        result["rac_version"] = _version(
            __salt__["onec.version"](tool="rac", profile=profile)
        )
        result["stage"] = "agent"
        result["agent_version"] = _version(
            __salt__["onec_agent.version"](auth=agent_auth, profile=profile)
        )
        result["versions_match"] = result["agent_version"] == result["rac_version"]
        if require_same_version and not result["versions_match"]:
            raise _SettingsError("VERSION_MISMATCH: exact version required")
        result["stage"] = "cluster"
        entries = __salt__["onec_cluster.list"](profile=profile)
        choices = [_id(r["cluster"]) for r in entries]
        if cluster is None and len(choices) != 1:
            raise _SettingsError("CLUSTER_MATCH: expected a single cluster")
        uid = choices[0] if cluster is None else cluster
        if choices.count(uid) != 1:
            raise _SettingsError("CLUSTER_MATCH: UUID not found or duplicated")
        result["cluster"] = uid
        result["stage"] = "servers"
        servers = __salt__["onec_server.list"](cluster=uid, auth=auth, profile=profile)
        identities = {_id(row["server"]) for row in servers}
        if len(identities) != len(servers) or any(
            "cluster" in row and _id(row["cluster"]) != uid for row in servers
        ):
            raise _SettingsError("SERVER_INVENTORY: duplicate or out-of-scope server")
        result["servers"] = len(servers)
        active = [
            _id(r["server"])
            for r in servers
            if r.get("status") == "active"
            and r.get("enabled") == "yes"
            and r.get("using") == "main"
        ]
        if not active and any(
            row.get("using") == "main" and ("status" not in row or "enabled" not in row)
            for row in servers
        ):
            if not _legacy_main(servers, uid, auth, profile):
                raise _SettingsError(
                    "MAIN_STATUS_UNKNOWN: insufficient central server evidence"
                )
            active = [_id(servers[0]["server"])]
            result["evidence"] = "manager_and_process"
        result["active_main"] = len(active)
        if not active:
            raise _SettingsError("NO_ACTIVE_MAIN: no enabled active central server")
        result.update(healthy=True, stage="complete")
    except (_SaltCommandError, _SaltInputError) as exc:
        result["error"] = _diagnostic(exc)
    except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError):
        result["error"] = "INCOMPLETE_CHECK: invalid or unavailable response"
    if not result["healthy"]:
        __context__["retcode"] = 1
    return result


def writer_status():
    """Probe the local writer lock without creating a lock file.

    Return ``scope: cachedir`` and a ``busy`` flag. The probe may briefly take a
    free lock. It neither reserves the next write nor checks RAS or other minions.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_health.writer_status
    """
    return _status(__opts__)
