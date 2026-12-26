"""1C counter states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_counter"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Update selected settings of an existing resource counter.

    Use booleans for metrics. Omitted metrics are preserved. Changing an
    existing selection is not supported, and dependent limits block updates.
    ``test=True`` checks the requested changes without writing.

    .. code-block:: yaml

        LabUsage:
          onec_counter.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - settings:
                cpu_time: true
    """
    return _apply(__salt__, __opts__, "onec_counter.update", locals())


def present(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Create or update a named resource counter.

    Creation requires ``collection_time``, ``group``, ``filter_type`` and at
    least one enabled metric in ``settings``. Selection filters also require a
    nonempty ``filter``. Dependent limits block changes to existing counters.
    ``test=True`` previews the change without writing.

    .. code-block:: yaml

        LabUsage:
          onec_counter.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - settings:
                collection_time: 60
                group: users
                filter_type: all
                duration: true
    """
    return _apply(__salt__, __opts__, "onec_counter.ensure", locals())


def absent(name, confirm, cluster=None, auth=None, profile=None, connection=None):
    """Remove a named resource counter only if no limit depends on it.

    Repeat the exact counter name in ``confirm``. Check monitoring consumers
    before removal; this state does not remove limits. ``test=True`` checks
    the target and dependencies without deleting the counter.

    .. code-block:: yaml

        RetiredLabUsage:
          onec_counter.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - confirm: RetiredLabUsage
    """
    return _apply(__salt__, __opts__, "onec_counter.remove", locals())
