"""1C profile execution functions."""

from saltext.onec.clients import policies as _api
from saltext.onec.clients import profiles as _security
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_profile"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List profile settings without descriptions, filters or error messages."""
    profile = _bind(__opts__, profile, connection)
    return _api.inventory(
        _Client(__opts__, __pillar__, profile), "profile", cluster, auth
    )


def update(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Update a named profile; defaults to plan only."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.reconcile(
            _Client(__opts__, __pillar__, profile),
            "profile",
            name,
            cluster,
            settings,
            auth,
            test,
        )


def ensure(name, cluster, auth=None, profile=None, test=True, connection=None):
    """Require a restrictive profile with no ACL entries; never overwrite existing rights."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _security.ensure(
            _Client(__opts__, __pillar__, profile), name, cluster, auth, test
        )


def info(name, cluster, auth=None, profile=None, connection=None):
    """Return access modes and the profile version, not descriptions or role lists."""
    profile = _bind(__opts__, profile, connection)
    return _security.info(_Client(__opts__, __pillar__, profile), name, cluster, auth)


def acl(name, cluster, category, auth=None, profile=None, connection=None):
    """List ACL names or directory aliases without values."""
    profile = _bind(__opts__, profile, connection)
    return _security.acl(
        _Client(__opts__, __pillar__, profile), name, cluster, category, auth
    )


def revoke(
    name,
    cluster,
    category,
    entry,
    confirm,
    expected_data_version,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Remove one ACL grant using the inspected profile version."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _security.revoke(
            _Client(__opts__, __pillar__, profile),
            name,
            cluster,
            category,
            entry,
            confirm,
            expected_data_version,
            auth,
            test,
        )


def remove(
    name,
    cluster,
    confirm,
    expected_data_version,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Remove an empty restrictive profile only in an empty cluster."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _security.remove(
            _Client(__opts__, __pillar__, profile),
            name,
            cluster,
            confirm,
            expected_data_version,
            auth,
            test,
        )


def ensure_hash(
    name,
    cluster,
    category,
    entry,
    digest,
    confirm,
    expected_data_version,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Add a single module/addin checksum after explicit confirmation; never replace."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _security.ensure_hash(
            _Client(__opts__, __pillar__, profile),
            name,
            cluster,
            category,
            entry,
            digest,
            confirm,
            expected_data_version,
            auth,
            test,
        )
