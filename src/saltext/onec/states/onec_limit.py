"""1C limit states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_limit"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Update an existing observation limit without changing its counter.

    Use nonnegative integer thresholds in ``settings``. The counter must
    collect each metric with a nonzero threshold. Omitted thresholds are
    preserved. Only ``action: none`` is supported. ``test=True`` reports
    planned changes without writing.

    .. code-block:: yaml

        LabObservation:
          onec_limit.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - settings:
                duration: 180
    """
    return _apply(__salt__, __opts__, "onec_limit.update", locals())


def present(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Create or update a named observation limit without interrupting work.

    For creation, set ``counter`` to an existing counter, ``action`` to
    ``none`` and a positive threshold for at least one collected metric.
    An existing limit cannot switch counters. ``test=True`` checks the plan
    against current inventory without writing.

    .. code-block:: yaml

        LabObservation:
          onec_limit.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - settings:
                counter: LabUsage
                action: none
                duration: 120
    """
    return _apply(__salt__, __opts__, "onec_limit.ensure", locals())


def absent(name, confirm, cluster=None, auth=None, profile=None, connection=None):
    """Remove one observation limit and leave its counter in place.

    Repeat the exact name in ``confirm``. Removal stops this observation;
    limits with actions other than ``none`` are protected. ``test=True``
    checks the limit without removing it.

    .. code-block:: yaml

        RetiredLabObservation:
          onec_limit.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - confirm: RetiredLabObservation
    """
    return _apply(__salt__, __opts__, "onec_limit.remove", locals())
