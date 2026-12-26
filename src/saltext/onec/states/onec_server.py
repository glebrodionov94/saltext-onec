"""1C server states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_server"
__opts__ = {}
__salt__ = {}


def managed(
    name,
    settings,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    expected_data_version=None,
    connection=None,
    write_policy="auto",
):
    """Update selected settings of an existing working server.

    Use a ``server`` UUID or a unique ``agent_host`` and ``agent_port`` pair.
    ``expected_data_version`` can guard changes against a reviewed server
    version. Role changes are refused. ``test=True`` compares ``settings``
    with current properties without writing.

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

    .. code-block:: yaml

        lab-worker-limits:
          onec_server.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - settings:
                connections_limit: 256
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_server.update",
        locals(),
        by_server=True,
        label_only=True,
    )


def present(
    name,
    agent_port,
    port_range,
    cluster=None,
    agent_host=None,
    settings=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Register a normal working server by agent host and port if missing.

    ``agent_host`` defaults to ``name``. Quote the ``min:max`` port range and
    exclude the agent port. Verify port availability separately. Conflicting
    ranges or explicit settings fail rather than updating an existing worker.
    ``test=True`` checks inventory without registering the server.

    .. code-block:: yaml

        worker.example.org:
          onec_server.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - agent_port: 1640
            - port_range: "1660:1691"
            - settings:
                using: normal
    """
    params = locals().copy()
    if agent_host is None:
        params["agent_host"] = name
    return _apply(__salt__, __opts__, "onec_server.ensure", params, label_only=True)


def absent(
    name,
    server,
    confirm,
    cluster=None,
    auth=None,
    profile=None,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Unregister an idle normal worker without disabling it first.

    Repeat the ``server`` UUID in ``confirm``. The worker must be active with
    another active, enabled main server. The default checks the whole cluster;
    ``activity_scope: server`` narrows that check. Prevent new work during
    removal. ``wait_idle`` only observes activity. ``test=True`` checks without
    waiting or removing the worker.

    .. code-block:: yaml

        retire-lab-worker:
          onec_server.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - confirm: 32345678-1234-4234-8234-123456789abc
            - activity_scope: cluster
            - wait_idle: false
    """
    return _apply(__salt__, __opts__, "onec_server.remove", locals(), label_only=True)


def enabled(
    name,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Enable a registered working server in the cluster.

    Select a ``server`` UUID or a unique ``agent_host`` and ``agent_port``.
    Enabling may admit work; it neither starts the OS service nor verifies
    readiness. ``test=True`` checks the administrative flag without changing it.

    .. code-block:: yaml

        enable-lab-worker:
          onec_server.enabled:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_server.enable",
        locals(),
        by_server=True,
        label_only=True,
    )


def disabled(
    name,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Disable an idle normal worker without stopping its OS service.

    Select a ``server`` UUID or agent host and port. The target must be active
    with another active, enabled main server. By default the entire cluster
    must be idle. ``activity_scope: server`` narrows the check. ``wait_idle``
    does not reroute work or end sessions. ``test=True`` checks immediately
    without waiting or disabling the worker.

    .. code-block:: yaml

        disable-lab-worker:
          onec_server.disabled:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - activity_scope: cluster
            - wait_idle: false
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_server.disable",
        locals(),
        by_server=True,
        label_only=True,
    )
