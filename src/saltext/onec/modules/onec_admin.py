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
    """List administrators for one agent or cluster.

    Use ``scope=agent`` without ``cluster``, or ``scope=cluster`` with a cluster
    UUID. ``auth`` names a Pillar credential for that scope. Returns a list of
    names, authentication methods and access flags, not passwords.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.list scope=cluster cluster="$C" auth=cluster_admin
    """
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
    """Register an administrator without rotating an existing password.

    Use ``scope=agent`` alone or ``scope=cluster`` with a cluster UUID. ``auth``
    names the current writer in Pillar. Supply a separate Pillar ``credential``
    whose user matches ``name``, or use ``os_user`` after bootstrap.

    The first administrator requires ``bootstrap=True`` and a writable password
    account. Only agent administrators can be read-only. Returns the added name
    and scope or ``{}`` if compatible. ``test=True`` previews the change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.ensure name=auditor scope=agent auth=agent_admin credential=agent_auditor read_only=True test=True
    """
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
    """Remove an administrator by exact name from one authority.

    Use ``scope=agent`` alone or ``scope=cluster`` with a cluster UUID. ``auth``
    must name a different writable administrator in Pillar. Returns the removed
    name and scope, or ``{}`` if absent.

    Warning: Removal is irreversible. ``test=True`` checks the request without
    revoking access. The caller and last writer are protected.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.remove name=auditor scope=agent auth=agent_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        _check(scope, cluster)
        return _admin.admin_absent(_client(profile), name, cluster, auth, test)
