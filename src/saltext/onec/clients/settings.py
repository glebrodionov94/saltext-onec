"""Internal RAC settings operations; client is bound by the caller."""

import re

from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.validation import _text, input_id
from saltext.onec.utils.validation import write_policy as _policy

from . import updates
from .common import (
    _cluster,
    _diff,
    _one,
    _options,
    _pick,
    _verified_change,
    _version,
    _version_guard,
)


def servers(client, cluster, auth=None):
    """List registered working servers."""
    rows, _ = _rows(
        client.run(["server", "list", _cluster(cluster), *client.auth(auth)]),
        "server",
    )
    return _pick(
        rows,
        "server name agent-host agent-port cluster-port port-range using status enabled infobases-limit memory-limit connections-limit dedicate-managers",
    )


_COUNTS = {
    "cluster": {
        "expiration-timeout",
        "lifetime-limit",
        "max-memory-size",
        "max-memory-time-limit",
        "session-fault-tolerance-level",
        "errors-count-threshold",
        "ping-period",
        "ping-timeout",
        "max-auth-attempts",
        "auth-lock-duration",
    },
    "server": {
        "infobases-limit",
        "memory-limit",
        "connections-limit",
        "safe-working-processes-memory-limit",
        "safe-call-memory-limit",
        "critical-total-memory",
        "temporary-allowed-total-memory",
        "temporary-allowed-total-memory-time-limit",
    },
}

_ENUMS = {
    "cluster": {"load-balancing-mode": ("performance", "memory")},
    "server": {"using": ("main", "normal"), "dedicate-managers": ("all", "none")},
}


def _input_text(value):
    try:
        return _text(value)
    except _Invalid:
        raise InvocationError("INPUT_INVALID: invalid setting text") from None


def _settings(mode, settings):
    if not isinstance(settings, dict) or not settings:
        raise InvocationError("Missing or invalid settings")
    values = {}
    for key, value in settings.items():
        if key in _COUNTS[mode]:
            if (
                type(value) is not int
                or value < 0
                or (key == "errors-count-threshold" and value > 100)
            ):
                raise InvocationError("Expected nonnegative integer in valid range")
        elif key in _ENUMS[mode]:
            if value not in _ENUMS[mode][key]:
                raise InvocationError("Unsupported setting value")
        elif mode == "server" and key == "port-range":
            if not re.fullmatch("[0-9]{1,5}:[0-9]{1,5}", _input_text(value)):
                raise InvocationError("Expected min:max")
            lo, hi = map(int, value.split(":"))
            if not 1 <= lo <= hi <= 65535:
                raise InvocationError("Invalid port range")
            value = f"{lo}:{hi}"
        elif mode == "cluster" and key == "name":
            _input_text(value)
        else:
            raise InvocationError("Unsupported property")
        values[key] = str(value)
    return values


def _manage(
    client,
    mode,
    cluster,
    uid,
    flags,
    write_auth,
    settings,
    test,
    expected_data_version=None,
    write_policy="auto",
    expected_endpoint=None,
):
    _policy(write_policy, test)
    preview = test
    desired = _settings(mode, settings)

    def read(*, allow_plain=False):
        detail = _one(
            client,
            [mode, "info", *flags],
            mode,
            uid,
            allow_plain=allow_plain,
        )
        if "cluster" in detail and _id(detail["cluster"]) != _id(cluster):
            raise _Invalid("RAC_IDENTITY_CONFLICT: unexpected cluster")
        if expected_endpoint is not None:
            host, port = detail.get("agent-host"), detail.get("agent-port")
            if (
                not isinstance(host, str)
                or not isinstance(port, str)
                or not re.fullmatch("[0-9]{1,5}", port)
                or (host.casefold(), int(port)) != expected_endpoint
            ):
                raise _Invalid("RAC_IDENTITY_CONFLICT: unexpected server endpoint")
        return detail

    row = read(
        allow_plain=(preview or write_policy == "auto")
        and expected_data_version is None
    )
    changes = _diff(row, desired)
    _version_guard(row, expected_data_version, changes)
    # On 8.5.4.2072 RAC silently ignores this field but commits other settings.
    if mode == "cluster" and "lifetime-limit" in changes:
        raise _Invalid(
            "LIFETIME_UNVERIFIED: refusing a partial cluster update; inspect restart policy"
        )
    if mode == "server" and "using" in changes:
        raise _Invalid("ROLE_CHANGE: server promotion or demotion is not supported")
    if changes and row["data-version"] is None and write_policy == "auto":
        return updates.plain_update(
            client, mode, cluster, flags, write_auth, row, changes, preview
        )
    if preview and changes and row["data-version"] is None:
        return {**changes, "plan_only": True}
    if not preview and changes:
        args = [mode, "update", *flags, *write_auth, _version(row.get("data-version"))]
        _verified_change(
            client,
            args + _options({k: desired[k] for k in changes}),
            read,
            desired,
        )
    return changes


def server_managed(
    client,
    cluster,
    server,
    settings,
    auth=None,
    test=True,
    expected_data_version=None,
    write_policy="auto",
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Change only named settings on an existing server using cluster credentials."""
    expected_endpoint = None
    if expected_agent_host is not None or expected_agent_port is not None:
        if (
            type(expected_agent_port) is not int
            or not 1 <= expected_agent_port <= 65535
        ):
            raise _Invalid(
                "Expected agent host and integer agent port (1-65535) together"
            )
        expected_endpoint = (_text(expected_agent_host).casefold(), expected_agent_port)
    return _manage(
        client,
        "server",
        cluster,
        server,
        [_cluster(cluster), "--server=" + input_id(server), *client.auth(auth)],
        [],
        settings,
        test,
        expected_data_version,
        write_policy,
        expected_endpoint=expected_endpoint,
    )


def cluster_managed(
    client,
    cluster,
    settings,
    agent_auth=None,
    test=True,
    expected_data_version=None,
    write_policy="auto",
):
    """Change an existing cluster with an agent credential, not a cluster credential."""
    return _manage(
        client,
        "cluster",
        cluster,
        cluster,
        [_cluster(cluster)],
        client.auth(agent_auth, "agent"),
        settings,
        test,
        expected_data_version,
        write_policy,
    )
