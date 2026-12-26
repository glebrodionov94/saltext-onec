"""1C cluster states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_cluster"
__opts__ = {}
__salt__ = {}


def managed(
    name,
    settings,
    cluster=None,
    agent_auth=None,
    profile=None,
    expected_data_version=None,
    connection=None,
):
    """Change existing cluster properties, never create a new cluster."""
    return _apply(__salt__, __opts__, "onec_cluster.update", locals(), label_only=True)


def present(name, host, port, agent_auth=None, profile=None, connection=None):
    """Guarantee registration by exact name and host/port, not other settings."""
    return _apply(__salt__, __opts__, "onec_cluster.ensure", locals(), scope=None)


def absent(name, cluster, confirm, auth=None, profile=None, connection=None):
    """Only a verified explicitly named and confirmed empty cluster may be removed."""
    return _apply(__salt__, __opts__, "onec_cluster.remove", locals(), scope=None)
