"""Read-only health of a single profile, agent and cluster. Does not log in to an IB."""

from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import SettingsError as _SettingsError
from saltext.onec.utils.validation import _test
from saltext.onec.utils.writer import status as _status

__virtualname__ = "onec_health"
__opts__ = {}

__salt__ = {}
__context__ = {}


def check(
    cluster=None, auth=None, agent_auth=None, profile=None, require_same_version=False
):
    """Report reachable RAC, RAS and at least one active central server, failing closed."""
    result = {"healthy": False, "stage": "local"}
    try:
        _test(require_same_version)
        result["rac_version"] = __salt__["onec.version"](tool="rac", profile=profile)
        result["stage"] = "agent"
        result["agent_version"] = __salt__["onec_agent.version"](
            auth=agent_auth, profile=profile
        )
        result["versions_match"] = result["agent_version"] == result["rac_version"]
        if require_same_version and not result["versions_match"]:
            raise _SettingsError("VERSION_MISMATCH: exact version required")
        result["stage"] = "cluster"
        entries = __salt__["onec_cluster.list"](profile=profile)
        choices = [_id(r["cluster"]) for r in entries]
        if cluster is None and len(choices) != 1:
            raise _SettingsError("CLUSTER_MATCH: expected a single cluster")
        uid = choices[0] if cluster is None else _id(cluster)
        if choices.count(uid) != 1:
            raise _SettingsError("CLUSTER_MATCH: UUID not found or duplicated")
        result["cluster"] = uid
        result["stage"] = "servers"
        servers = __salt__["onec_server.list"](cluster=uid, auth=auth, profile=profile)
        result["servers"] = len(servers)
        active = [
            _id(r["server"])
            for r in servers
            if r.get("status") == "active"
            and r.get("enabled") == "yes"
            and r.get("using") == "main"
        ]
        result["active_main"] = len(active)
        if not active:
            raise _SettingsError("NO_ACTIVE_MAIN: no enabled active central server")
        result.update(healthy=True, stage="complete")
    except (_SettingsError, _CommandError) as exc:
        result["error"] = str(exc)
    except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError):
        result["error"] = "INCOMPLETE_CHECK: invalid or unavailable response"
    if not result["healthy"]:
        __context__["retcode"] = 1
    return result


def writer_status():
    """Probe current local lock contention. This is not a reservation or RAS query."""
    return _status(__opts__)
