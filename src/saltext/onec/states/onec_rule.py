"""1C rule states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_rule"
__opts__ = {}
__salt__ = {}


def managed(
    name,
    rules,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    prune=False,
    auth=None,
    profile=None,
    connection=None,
    allow_unversioned=False,
):
    """Reconcile the complete ordered assignment rule list for one worker.

    Select a ``server`` UUID or a unique ``agent_host`` and ``agent_port``.
    List each rule once. Extra rules cause failure unless ``prune: true``
    authorizes deletion, including rules added by others. ``test=True`` plans
    edits without writing. Cluster-wide activation is a separate operation.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    .. code-block:: yaml

        lab-worker-rules:
          onec_rule.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - prune: false
            - rules:
                - object_variant: connection
                  infobase_name: LabLedger
                  rule_type: auto
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.reconcile",
        locals(),
        by_server=True,
        label_only=True,
    )


def present(
    name,
    rule_type,
    position=None,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
    allow_unversioned=False,
):
    """Insert or move one assignment rule without reordering other rules.

    Choose a worker and specify either ``object_type`` or ``object_variant``.
    Omit zero-based ``position`` to keep a match in place or append a new rule.
    A conflicting action or priority for the same selector fails. ``test=True``
    previews the edit without writing. This state never activates rules.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    .. code-block:: yaml

        lab-ledger-placement:
          onec_rule.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - object_variant: connection
            - infobase_name: LabLedger
            - rule_type: auto
            - priority: 1
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.ensure",
        locals(),
        by_server=True,
        label_only=True,
    )


def absent(
    name,
    rule_type,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
    allow_unversioned=False,
):
    """Remove one unambiguous assignment rule without activating changes.

    Specify the worker, exact selector, ``rule_type`` and matching ``priority``.
    Duplicate matches fail. Rules have no owner label; review placement before
    removing a rule another operator may rely on. ``test=True`` checks the
    current list without writing.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    .. code-block:: yaml

        retired-lab-placement:
          onec_rule.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - server: 32345678-1234-4234-8234-123456789abc
            - object_variant: connection
            - infobase_name: RetiredLabLedger
            - rule_type: auto
            - priority: 1
    """
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.remove",
        locals(),
        by_server=True,
        label_only=True,
    )
