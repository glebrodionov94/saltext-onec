"""Internal RAC settings operations; client is bound by the caller."""

import re

from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.validation import input_id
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
from .servers import _check_range_update, _expected, _input_text, _range, _ref


def _scope(row, cluster):
    if "cluster" in row and _id(row["cluster"]) != _id(cluster):
        raise _Invalid("RAC_IDENTITY_CONFLICT: unexpected cluster")


def servers(client, cluster, auth=None):
    """List registered working servers."""
    rows, _ = _rows(
        client.run(["server", "list", _cluster(cluster), *client.auth(_ref(auth))]),
        "server",
    )
    for row in rows:
        _scope(row, cluster)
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
            try:
                _range(value)
            except _Invalid:
                raise InvocationError("INPUT_INVALID: invalid port range") from None
        elif mode == "cluster" and key == "name":
            _input_text(value)
        else:
            raise InvocationError("Unsupported property")
        values[key] = str(value)
    return values


def _number(value):
    if not re.fullmatch(r"0|[1-9][0-9]*", value):
        raise _Invalid("RAC_PARSE: invalid numeric setting")
    try:
        return int(value)
    except ValueError:
        raise _Invalid("RAC_PARSE: oversized numeric setting") from None


def _projection(mode, row):
    keys = (_COUNTS[mode] | _ENUMS[mode].keys()) - {"lifetime-limit", "using"}
    keys.add("name" if mode == "cluster" else "port-range")
    spec = {
        key: _number(value) if key in _COUNTS[mode] else value
        for key, value in row.items()
        if key in keys
    }
    try:
        if spec:
            _settings(mode, spec)
    except InvocationError:
        raise _Invalid("RAC_PARSE: invalid setting") from None
    return spec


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
    if expected_data_version is not None and (
        not isinstance(expected_data_version, str)
        or not re.fullmatch(r"[a-fA-F0-9]{1,256}", expected_data_version)
    ):
        raise InvocationError(
            "VERSION_INVALID: expected a hexadecimal data_version string"
        )
    preview = test
    desired = _settings(mode, settings)
    # Resolve credential references only after static validation. Cluster
    # changes use agent credentials on writes only; server reads need auth too.
    if mode == "cluster":
        write_auth = client.auth(_ref(write_auth), "agent")
    else:
        credentials = client.auth(_ref(write_auth))
        inventory_flags = [flags[0], *credentials]
        flags = [*flags, *credentials]
        write_auth = []

    def read(*, allow_plain=False):
        detail = _one(
            client,
            [mode, "info", *flags],
            mode,
            uid,
            allow_plain=allow_plain,
        )
        _scope(detail, cluster)
        # Never publish an unvalidated provider value as the old half of a diff.
        _projection(mode, {key: detail[key] for key in desired.keys() & detail.keys()})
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
    if mode == "server" and "port-range" in changes:
        expected_endpoint = _check_range_update(
            client, inventory_flags, row, desired["port-range"]
        )
    if changes and row["data-version"] is None and write_policy == "auto":
        return updates.plain_update(
            client, mode, cluster, flags, write_auth, row, changes, preview
        )
    if preview and changes and row["data-version"] is None:
        return {**changes, "plan_only": True}
    if not preview and changes:
        args = [mode, "update", *flags, *write_auth, _version(row.get("data-version"))]
        changes.update(
            _verified_change(
                client,
                args + _options({k: desired[k] for k in changes}),
                read,
                desired,
                before=row,
            )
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
    expected_endpoint = _expected(expected_agent_host, expected_agent_port)
    return _manage(
        client,
        "server",
        cluster,
        server,
        [_cluster(cluster), "--server=" + input_id(server)],
        auth,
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
        agent_auth,
        settings,
        test,
        expected_data_version,
        write_policy,
    )
