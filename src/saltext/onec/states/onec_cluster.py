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
    write_policy="auto",
):
    """Update only the specified properties of an existing cluster.

    ``name`` is a label. Supply the ``cluster`` UUID unless RAS lists exactly
    one cluster. ``agent_auth`` references agent credentials in Pillar.
    ``expected_data_version`` can guard a change; changes to ``lifetime_limit``
    are refused. ``test=True`` previews differences without writing.

    ``write_policy`` defaults to ``auto`` and uses the object version when
    available. With matching RAC and agent builds, Linux 8.3.27.1559
    allows these changes without a version:
    ``name``, ``expiration_timeout`` and ``load_balancing_mode``.
    Windows 8.5.1.1423 allows only ``name`` and ``expiration_timeout``.
    Unversioned updates require exclusive administration; conflict checks
    are not atomic. ``strict`` requires a version for updates. ``read_only``
    requires test mode.

    .. code-block:: yaml

        lab-cluster-timeout:
          onec_cluster.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - agent_auth: lab_agent_admin
            - settings:
                expiration_timeout: 120
    """
    return _apply(__salt__, __opts__, "onec_cluster.update", locals(), label_only=True)


def present(name, host, port, agent_auth=None, profile=None, connection=None):
    """Register a cluster by exact name, host and port if missing.

    Use the cluster endpoint, not the RAS port. ``agent_auth`` references
    agent credentials in Pillar. A conflicting name or endpoint fails rather
    than replacing an existing cluster. ``test=True`` checks registrations
    without creating a cluster or testing write access.

    .. code-block:: yaml

        LabCluster:
          onec_cluster.present:
            - profile: lab
            - host: cluster.example.org
            - port: 1641
            - agent_auth: lab_agent_admin
    """
    return _apply(__salt__, __opts__, "onec_cluster.ensure", locals(), scope=None)


def absent(name, cluster, confirm, auth=None, profile=None, connection=None):
    """Remove an empty, idle cluster with a single main server.

    Verify the exact name and repeat the ``cluster`` UUID in ``confirm``.
    The last cluster is protected. Prevent new activity and concurrent changes
    during removal. ``test=True`` checks inventory without deleting anything.

    .. code-block:: yaml

        RetiredLabCluster:
          onec_cluster.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - confirm: 12345678-1234-4234-8234-123456789abc
    """
    return _apply(__salt__, __opts__, "onec_cluster.remove", locals(), scope=None)
