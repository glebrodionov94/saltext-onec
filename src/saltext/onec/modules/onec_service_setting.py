"""Manage pending service settings; separate from manager services."""

from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.clients.service_settings import Settings as _Settings
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_service_setting"
__opts__ = {}
__pillar__ = {}


def _api(scope, cluster, server, auth, profile):
    return _Settings(
        _Client(__opts__, __pillar__, profile), scope, cluster, server, auth
    )


def snapshot(scope, cluster, server=None, auth=None, profile=None, connection=None):
    """Read stored service settings and their list version.

    Use ``scope=cluster`` without ``server`` or ``scope=server`` with a server
    UUID. ``auth`` names a Pillar credential. Return ``settings`` with identities
    and ``data_version``, excluding paths. A snapshot without a version cannot
    guard a write. Modern rows for service 18 and a named infobase retain raw
    fields alongside typed ``settings`` for reuse. Refresh after each change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service_setting.snapshot cluster=11111111-1111-4111-8111-111111111111 scope=cluster auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _api(scope, cluster, server, auth, profile).snapshot()


def ensure(
    scope,
    cluster,
    service,
    infobase_name,
    settings,
    server=None,
    expected_data_version=None,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Create or update a pending binary data setting for service 18.

    Check the exact ``infobase_name``; the infobase need not exist yet. Use
    transfer options for ``scope=cluster`` or a server UUID and size or speed
    options for ``scope=server``. Optionally pin the snapshot version with
    ``expected_data_version``. ``auth`` names a Pillar credential. Return a change
    mapping with typed ``fields`` (old/new by option), or ``{}`` if unchanged.
    ``test=True`` only plans. Never modify active
    settings or activate changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service_setting.ensure cluster=11111111-1111-4111-8111-111111111111 scope=cluster service=18 infobase_name=ERP settings='{number_of_days_before_data_transfer: 7}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api(scope, cluster, server, auth, profile).change(
            "ensure", service, infobase_name, settings, expected_data_version, test
        )


def update(
    scope,
    cluster,
    service,
    infobase_name,
    settings,
    server=None,
    expected_data_version=None,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Update an existing pending service 18 setting without activating it.

    Use the exact ``infobase_name`` and scope-specific ``settings``. Supply a
    server UUID only for ``scope=server``. Optionally pass the list version as
    ``expected_data_version``. ``auth`` names a Pillar credential. Return the
    setting UUID and typed old/new ``fields``, or ``{}`` if unchanged. Active settings
    cannot be changed. ``test=True`` only plans the update.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service_setting.update cluster=11111111-1111-4111-8111-111111111111 scope=server server=22222222-2222-4222-8222-222222222222 service=18 infobase_name=ERP settings='{service_data_access_speed: low}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api(scope, cluster, server, auth, profile).change(
            "update", service, infobase_name, settings, expected_data_version, test
        )


def remove(
    scope,
    cluster,
    service,
    infobase_name,
    confirm,
    expected_data_version,
    server=None,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Remove a pending service 18 setting by scope and exact infobase name.

    Warning: deletion discards the stored setting. Pass a server UUID only for
    ``scope=server``. From the same snapshot, use the setting UUID as ``confirm``
    and the list version as ``expected_data_version``. ``auth`` names a Pillar
    credential. Return the removed UUID and typed ``fields`` with null new
    values, or ``{}`` if absent. Active settings are
    protected. ``test=True`` only plans removal.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service_setting.remove cluster=11111111-1111-4111-8111-111111111111 scope=cluster service=18 infobase_name=ERP confirm=44444444-4444-4444-8444-444444444444 expected_data_version=0123abcd auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api(scope, cluster, server, auth, profile).change(
            "remove", service, infobase_name, None, expected_data_version, test, confirm
        )


def activate_cluster(
    cluster,
    confirm,
    expected_data_version,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Activate all pending cluster settings in one operation.

    Warning: this affects the entire cluster, including changes by other
    operators. Review ``snapshot`` with ``scope=cluster``. Pass every pending
    setting UUID exactly once in ``confirm`` and its list version as
    ``expected_data_version``. Only service 18 with a named infobase and
    ``scalability: no`` is supported. ``auth`` names a Pillar credential. Return
    the activated UUIDs or ``{}`` if already active. ``test=True`` only plans.
    After errors, inspect the full snapshot before retrying.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_service_setting.activate_cluster cluster=11111111-1111-4111-8111-111111111111 confirm='[44444444-4444-4444-8444-444444444444]' expected_data_version=0123abcd auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api("cluster", cluster, None, auth, profile).activate_cluster(
            confirm, expected_data_version, test
        )
