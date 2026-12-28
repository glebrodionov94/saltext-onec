"""1C server execution functions."""

from saltext.onec.clients import servers as _lifecycle
from saltext.onec.clients import settings as _settings
from saltext.onec.clients.common import _cluster, _one, _pick
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import input_id as _id
from saltext.onec.utils.validation import write_policy as _policy
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_server"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, auth=None, profile=None, connection=None):
    """List working servers registered in a cluster.

    Pass a ``cluster`` UUID and a cluster Pillar reference in ``auth``. Returns
    a list of server UUIDs, agent endpoints, roles, status and available limits.
    Use the UUID, not the display name, for changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.list cluster="$C" auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _public(_settings.servers(_client(profile), cluster, auth))


def info(cluster, server, auth=None, profile=None, connection=None):
    """Read one working server by cluster and server UUID.

    ``auth`` names a cluster credential in Pillar. Returns a mapping of
    endpoint, role, status, limits and ``data_version``. Use this version for
    guarded updates, not a version from the server list.

    Reuse nonempty typed ``settings`` for update, not the flat inventory.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.info cluster="$C" server="$S" auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    client = _client(profile)
    row = _one(
        client,
        [
            "server",
            "info",
            _cluster(cluster),
            "--server=" + _id(server),
            *client.auth(_lifecycle._ref(auth)),
        ],
        "server",
        server,
        allow_plain=True,
    )
    _settings._scope(row, cluster)
    detail = _pick(
        [row],
        "server agent-host agent-port cluster-port name port-range using dedicate-managers status enabled data-version "
        + " ".join(sorted(_settings._COUNTS["server"])),
    )[0]
    detail["settings"] = _settings._projection("server", row)
    return _public(detail)


def update(
    cluster,
    server,
    settings,
    auth=None,
    profile=None,
    test=True,
    expected_data_version=None,
    connection=None,
    write_policy="auto",
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Update selected settings on an existing working server.

    Pass the ``cluster`` and ``server`` UUIDs, a ``settings`` mapping and a
    cluster Pillar reference in ``auth``. To guard a change, copy
    ``expected_data_version`` from the server's ``data_version`` in
    ``onec_server.info``. Role changes are refused.

    Supply ``expected_agent_host`` and integer ``expected_agent_port`` together
    to check the UUID's endpoint on the initial read and each verification.
    Host matching ignores case. These guards never change the endpoint.

    Returns old and new values or ``{}`` if unchanged. ``test=True`` previews
    the change without writing.

    ``write_policy`` defaults to ``auto`` and uses the object version when
    available. With matching RAC and agent builds, Linux 8.3.27.1559
    allows these changes without a version:
    ``connections_limit``, ``infobases_limit``, ``safe_call_memory_limit``
    and ``temporary_allowed_total_memory_time_limit``.
    Windows 8.5.1.1423 allows only ``connections_limit`` and
    ``infobases_limit``.
    Unversioned updates require exclusive administration; conflict checks
    are not atomic. ``strict`` requires a version for updates. ``read_only``
    requires test mode.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.update cluster="$C" server="$S" settings='{"connections_limit":256}' auth=cluster_admin test=True
    """
    _policy(write_policy, test)
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _settings.server_managed(
                _client(profile),
                cluster,
                server,
                _options(settings),
                auth,
                test,
                expected_data_version,
                write_policy,
                expected_agent_host=expected_agent_host,
                expected_agent_port=expected_agent_port,
            )
        )


def ensure(
    cluster,
    agent_host,
    agent_port,
    port_range,
    auth=None,
    settings=None,
    profile=None,
    test=True,
    connection=None,
):
    """Register a normal working server in the specified cluster.

    The case-insensitive ``agent_host`` and integer ``agent_port`` identify the
    worker. Supply one ``port_range`` as ``min:max`` and a cluster Pillar
    reference in ``auth``. A conflicting range or explicit ``settings`` value is
    rejected rather than overwritten.

    Returns the registration change or ``{}`` for a match. ``test=True`` plans
    only; the worker UUID is available after registration. A verified but
    unavailable registration raises a partial error with its registered endpoint.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.ensure cluster="$C" agent_host=worker.example.org agent_port=1640 port_range='1660:1691' auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.present(
                _client(profile),
                cluster,
                agent_host,
                agent_port,
                port_range,
                auth,
                settings,
                test,
            )
        )


def remove(
    cluster,
    server,
    confirm,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Unregister an idle secondary server from the specified cluster.

    Repeat the ``server`` UUID in ``confirm``. ``auth`` names a cluster
    credential in Pillar. The worker must be active with another active, enabled
    main server. The idle check covers the cluster unless
    ``activity_scope=server``. Set ``wait_idle=True`` to poll before a write.

    Warning: Removal is irreversible. Prevent new connections. ``test=True``
    checks without waiting or writing. Returns the server UUID change or ``{}``
    if already absent.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.remove cluster="$C" server="$S" confirm="$S" auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.absent(
                _client(profile),
                cluster,
                server,
                confirm,
                auth,
                test,
                wait_idle,
                drain_timeout,
                drain_interval,
                activity_scope,
            )
        )


def enable(
    cluster,
    server,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Enable a working server by cluster and server UUID.

    ``auth`` names a cluster administrator in Pillar. This sets the
    administrative flag, not the OS service state, and does not prove readiness.
    Returns the old and new ``enabled`` values or ``{}`` if already enabled.
    ``test=True`` only previews the change.

    Supply ``expected_agent_host`` and integer ``expected_agent_port`` together
    to guard the UUID against endpoint changes. Host matching ignores case.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.enable cluster="$C" server="$S" auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.enabled(
                _client(profile),
                cluster,
                server,
                auth,
                test,
                expected_agent_host=expected_agent_host,
                expected_agent_port=expected_agent_port,
            )
        )


def disable(
    cluster,
    server,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
    expected_agent_host=None,
    expected_agent_port=None,
):
    """Disable an idle secondary server without terminating sessions.

    Pass the ``cluster`` and ``server`` UUIDs and a cluster Pillar reference in
    ``auth``. The active worker needs another active, enabled main server. The
    idle check covers the cluster unless ``activity_scope=server``. Use
    ``wait_idle=True`` for bounded polling before a write.

    Returns the ``enabled`` change or ``{}`` if already disabled. ``test=True``
    checks without waiting or writing. Prevent new connections during
    maintenance.

    Supply ``expected_agent_host`` and integer ``expected_agent_port`` together
    to guard the UUID against endpoint changes. Host matching ignores case.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.disable cluster="$C" server="$S" auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.disabled(
                _client(profile),
                cluster,
                server,
                auth,
                test,
                wait_idle,
                drain_timeout,
                drain_interval,
                activity_scope,
                expected_agent_host=expected_agent_host,
                expected_agent_port=expected_agent_port,
            )
        )


def workload(cluster, server, auth=None, profile=None, connection=None):
    """Measure activity on one active working server.

    Supply the ``cluster`` and ``server`` UUIDs and a cluster Pillar reference
    in ``auth``. Returns process, session and connection counts, including a
    separate internal count, plus ``unknown`` and ``idle``. Unknown ownership is
    not proof of idleness.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.workload cluster="$C" server="$S" auth=cluster_reader
    """
    return _lifecycle.workload(
        _client(_bind(__opts__, profile, connection)), cluster, server, auth
    )


def wait_idle(
    cluster,
    server,
    auth=None,
    profile=None,
    connection=None,
    drain_timeout=120,
    drain_interval=5,
):
    """Poll one active working server until it is idle.

    Supply the ``cluster`` and ``server`` UUIDs and a cluster Pillar reference
    in ``auth``. ``drain_timeout`` and ``drain_interval`` are in seconds.
    Returns the idle workload snapshot or raises on timeout, unknown ownership
    or a failed read.

    Polling never reroutes work, disconnects clients or prevents new activity.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_server.wait_idle cluster="$C" server="$S" auth=cluster_reader drain_timeout=120 drain_interval=5
    """
    return _lifecycle.wait_idle(
        _client(_bind(__opts__, profile, connection)),
        cluster,
        server,
        auth,
        drain_timeout,
        drain_interval,
    )
