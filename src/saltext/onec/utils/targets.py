"""Bind a single Salt state invocation to a stable RAC cluster UUID."""

from saltext.onec.utils.errors import SaltCommandError, SaltInputError, diagnostic
from saltext.onec.utils.parser import canonical_id


class TargetError(ValueError):
    """Safe operator-facing message, never includes raw RAC diagnostics."""


def resolve(salt, cluster, scope="cluster", profile=None):
    if scope == "agent":
        if cluster is not None:
            raise TargetError("scope=agent cannot be combined with cluster")
        return None
    if scope != "cluster":
        raise TargetError("Expected scope=agent or scope=cluster")
    if cluster is None:
        try:
            rows = salt["onec_cluster.list"](
                **({} if profile is None else {"profile": profile})
            )
        except (SaltCommandError, SaltInputError) as exc:
            raise TargetError(diagnostic(exc)) from None
        except Exception:  # noqa: BLE001 - never include underlying transport errors
            raise TargetError(
                "Cannot read cluster inventory from RAS; no changes made"
            ) from None
        if not isinstance(rows, list) or any(not isinstance(x, dict) for x in rows):
            raise TargetError("Malformed cluster inventory")
        if not rows:
            raise TargetError("RAS returned no clusters; no changes made")
        if len(rows) != 1:
            raise TargetError(
                f"RAS returned {len(rows)} clusters; specify cluster UUID explicitly"
            )
        cluster = rows[0].get("cluster")
    try:
        return canonical_id(cluster)
    except ValueError:
        pass
    raise TargetError("Invalid cluster UUID; no changes made")


def _server_id(value):
    try:
        return canonical_id(value)
    except ValueError:
        pass
    raise TargetError("SERVER_INVALID: invalid server UUID")


def worker(salt, cluster, server, host, port, auth, profile):
    """Resolve a working server by UUID or an exact host and agent port pair."""
    if server is not None:
        if host is not None or port is not None:
            raise TargetError(
                "SERVER_CONFLICT: use UUID or agent_host and agent_port, never both"
            )
        return _server_id(server)
    if (
        not isinstance(host, str)
        or not host
        or not host.isprintable()
        or host != host.strip()
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise TargetError(
            "SERVER_INVALID: supply server UUID or both agent_host and integer agent_port"
        )
    try:
        rows = salt["onec_server.list"](cluster=cluster, auth=auth, profile=profile)
    except (SaltCommandError, SaltInputError) as exc:
        raise TargetError(diagnostic(exc)) from None
    except Exception:  # noqa: BLE001 - shield underlying CLI exceptions
        raise TargetError("SERVER_INVENTORY: cannot read working servers") from None
    if not isinstance(rows, list):
        raise TargetError("SERVER_INVENTORY: malformed response")
    matches = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("agent_host"), str)
            or not row["agent_host"]
        ):
            raise TargetError("SERVER_INVENTORY: missing host")
        actual = row.get("agent_port")
        if (
            not isinstance(actual, str)
            or not actual.isascii()
            or not actual.isdecimal()
            or len(actual) > 5
            or not 1 <= int(actual) <= 65535
        ):
            raise TargetError("SERVER_INVENTORY: invalid port")
        uid = _server_id(row.get("server"))
        if row["agent_host"].casefold() == host.casefold() and int(actual) == port:
            matches.append(uid)
    if len(matches) != 1:
        raise TargetError(
            f"SERVER_MATCH: expected exactly one matching working server, found {len(matches)}"
        )
    return matches[0]
