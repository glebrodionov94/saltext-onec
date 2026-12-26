"""1C admin states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_admin"
__opts__ = {}
__salt__ = {}


def present(
    name,
    scope=None,
    credential=None,
    cluster=None,
    auth=None,
    bootstrap=False,
    read_only=None,
    os_user=None,
    profile=None,
    connection=None,
    write_policy="auto",
    auth_methods=None,
):
    """Ensure the named administrator exists without rotating its password.

    Set ``scope`` to ``cluster`` or to ``agent`` without a cluster UUID.
    For password access, ``credential`` names a Pillar entry whose user must
    match ``name``; ``auth`` identifies the existing writer. Reserve ``bootstrap``
    for the first password administrator. ``os_user`` binds an existing OS
    identity; provide both inputs with ``auth_methods: [pwd, os]`` for dual
    access. Omitted ``read_only`` preserves an existing role. Cluster
    read-only requests are refused.
    ``test=True`` checks the list without granting access.

    ``write_policy=auto`` prefers versioned writes. Without list versions,
    RAC and the agent must both match Linux 8.3.27.1559 or Windows 8.5.1.1423.
    These writes require exclusive administration. Use ``strict`` to require
    versions or ``read_only`` for test mode only.
    Without list versions, ``read_only=True`` is refused even for agents.

    .. code-block:: yaml

        LabOperator:
          onec_admin.present:
            - scope: cluster
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - credential: lab_operator
    """
    return _apply(__salt__, __opts__, "onec_admin.ensure", locals(), scope="admin")


def absent(
    name,
    scope=None,
    cluster=None,
    auth=None,
    profile=None,
    connection=None,
    write_policy="auto",
):
    """Remove the named administrator from one explicit scope.

    Use ``scope: cluster`` or ``scope: agent`` without a cluster UUID.
    Set ``auth`` to the Pillar reference for another writable administrator.
    Removal revokes access; the caller and last writer are protected.
    ``test=True`` checks the administrator list without removing anyone.

    ``write_policy=auto`` prefers versioned writes. Without list versions,
    RAC and the agent must both match Linux 8.3.27.1559 or Windows 8.5.1.1423.
    These writes require exclusive administration. Use ``strict`` to require
    versions or ``read_only`` for test mode only.

    .. code-block:: yaml

        RetiredLabOperator:
          onec_admin.absent:
            - scope: cluster
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
    """
    return _apply(__salt__, __opts__, "onec_admin.remove", locals(), scope="admin")
