"""Declare per-IB service settings, not service activation."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_service_setting"
__opts__ = {}
__salt__ = {}


def present(
    name,
    scope,
    service,
    infobase_name,
    settings,
    cluster=None,
    server=None,
    expected_data_version=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Create or update a stored service 18 setting without activating it.

    Use the exact ``infobase_name``; the infobase need not exist yet. Supply
    ``server`` only for ``scope: server``, where its UUID is required. Settings
    depend on scope. Active records cannot be changed. ``test=True`` previews
    the change without writing.

    .. code-block:: yaml

        lab-transfer-policy:
          onec_service_setting.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - scope: cluster
            - service: 18
            - infobase_name: LabLedger
            - settings:
                number_of_days_before_data_transfer: 7
    """
    return _apply(
        __salt__, __opts__, "onec_service_setting.ensure", locals(), label_only=True
    )


def managed(
    name,
    scope,
    service,
    infobase_name,
    settings,
    cluster=None,
    server=None,
    expected_data_version=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Update an existing pending service 18 setting without activating it.

    Match the exact ``infobase_name`` and scope. Server scope requires a
    ``server`` UUID; cluster scope forbids it. ``expected_data_version`` can
    pin the reviewed snapshot. Missing records and edits to active settings
    are refused. ``test=True`` reports differences without writing.

    .. code-block:: yaml

        lab-worker-storage:
          onec_service_setting.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - scope: server
            - server: 32345678-1234-4234-8234-123456789abc
            - service: 18
            - infobase_name: LabLedger
            - settings:
                service_data_access_speed: low
    """
    return _apply(
        __salt__, __opts__, "onec_service_setting.update", locals(), label_only=True
    )


def absent(
    name,
    scope,
    service,
    infobase_name,
    confirm,
    expected_data_version,
    cluster=None,
    server=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Remove one pending service 18 setting without activating other changes.

    Match the scope and exact ``infobase_name``. Supply the setting UUID in
    ``confirm`` and ``expected_data_version`` from the same reviewed snapshot.
    Server scope also requires its ``server`` UUID. Active settings are
    protected. ``test=True`` checks the target without discarding the setting.

    .. code-block:: yaml

        retire-lab-transfer-policy:
          onec_service_setting.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - scope: cluster
            - service: 18
            - infobase_name: RetiredLabLedger
            - confirm: 42345678-1234-4234-8234-123456789abc
            - expected_data_version: "0123abcd"
    """
    return _apply(
        __salt__, __opts__, "onec_service_setting.remove", locals(), label_only=True
    )
