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
    """List settings, identities and the list version without filesystem paths."""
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
    """Create or reconcile a pending service setting; never activate."""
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
    """Reconcile an existing pending service setting; never activate."""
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
    """Remove a confirmed pending setting at the inspected list version."""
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
    """Explicitly activate all reviewed pending cluster settings, with no automatic retry."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api("cluster", cluster, None, auth, profile).activate_cluster(
            confirm, expected_data_version, test
        )
