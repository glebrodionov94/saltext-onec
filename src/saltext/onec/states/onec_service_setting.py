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
    """Ensure pending settings for one named infobase."""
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
    """Reconcile a pending setting without creating one."""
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
    """Remove one confirmed pending setting by UUID and version."""
    return _apply(
        __salt__, __opts__, "onec_service_setting.remove", locals(), label_only=True
    )
