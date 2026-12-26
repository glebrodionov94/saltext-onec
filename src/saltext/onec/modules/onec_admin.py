"""1C admin execution functions."""

from saltext.onec.clients import admin as _admin
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_admin"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def _check(scope, cluster):
    if scope not in ("agent", "cluster") or (scope == "agent") != (cluster is None):
        raise _Invalid("Specify scope=agent without cluster or scope=cluster with UUID")


def list_(scope, cluster=None, auth=None, profile=None, connection=None):
    """List administrators of exactly one authority."""
    profile = _bind(__opts__, profile, connection)
    _check(scope, cluster)
    return _public(_admin.admins(_client(profile), cluster, auth))


def ensure(
    name,
    scope,
    credential=None,
    cluster=None,
    auth=None,
    bootstrap=False,
    read_only=False,
    os_user=None,
    profile=None,
    test=True,
    connection=None,
):
    """Ensure a password or OS admin. Never silently replace an existing method."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        _check(scope, cluster)
        return _admin.admin_present(
            _client(profile),
            name,
            credential,
            cluster,
            auth,
            bootstrap,
            test,
            read_only,
            os_user,
        )


def remove(
    name, scope, cluster=None, auth=None, profile=None, test=True, connection=None
):
    """Remove a different admin; keep the authenticated writer."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        _check(scope, cluster)
        return _admin.admin_absent(_client(profile), name, cluster, auth, test)
