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
):
    """Manage an existing worker by UUID or host and agent port."""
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
    """Register a working server by host and agent port, never replacing it."""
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
    """Unregister a specific idle working server; confirm must match its UUID."""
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
    """Keep the selected working server enabled."""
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
    """Keep the selected working server disabled."""
    return _apply(
        __salt__,
        __opts__,
        "onec_server.disable",
        locals(),
        by_server=True,
        label_only=True,
    )
