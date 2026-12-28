"""1C admin execution functions."""

from saltext.onec.clients import admin as _admin
from saltext.onec.clients import admin_queries as _queries
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.errors import InvocationError as _Invalid
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import input_id as _id
from saltext.onec.utils.validation import write_policy as _policy
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_admin"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def _check(scope, cluster):
    if scope not in ("agent", "cluster") or (scope == "agent") != (cluster is None):
        raise _Invalid(
            "SCOPE_INVALID: specify scope=agent without cluster or scope=cluster with UUID"
        )
    if cluster is not None:
        _id(cluster)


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


def info(name, scope, cluster=None, auth=None, profile=None, connection=None):
    """Return one administrator by exact name, never a password.

    Use ``scope=agent`` without a cluster or ``scope=cluster`` with its UUID.
    ``auth`` refers to the current administrator in Pillar. An absent name
    raises ``ADMIN_NOT_FOUND``; use ``exists`` for an absence check.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.info name=auditor scope=agent auth=agent_admin
    """
    _check(scope, cluster)
    client = _client(_bind(__opts__, profile, connection))
    return _public(_queries.info(client, name, cluster=cluster, auth=auth))


def exists(name, scope, cluster=None, auth=None, profile=None, connection=None):
    """Check whether an administrator exists in the selected authority.

    Specify an exact name and a cluster UUID only for ``scope=cluster``.
    Returns a boolean. Unavailable, ambiguous and malformed inventories
    are errors, never evidence that an administrator is missing.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.exists name=auditor scope=agent auth=agent_admin
    """
    _check(scope, cluster)
    client = _client(_bind(__opts__, profile, connection))
    return _queries.exists(client, name, cluster=cluster, auth=auth)


def verify(scope, auth, cluster=None, profile=None, connection=None):
    """Verify password authentication against a protected administrator list.

    ``auth`` is a Pillar reference, not a password. For ``scope=cluster``
    supply the cluster UUID. Returns True for verified access or False on
    explicit authentication rejection. An unprotected list or an inconclusive
    check is an error. This does not test write permissions or OS sign-in.
    Avoid repeated checks: failed logins can trigger account lockout.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.verify scope=cluster cluster="$C" auth=cluster_admin
    """
    _check(scope, cluster)
    client = _client(_bind(__opts__, profile, connection))
    return _queries.verify(client, auth, cluster=cluster)


def capabilities(scope, profile=None, connection=None):
    """Describe local administrative CLI options for an agent or cluster.

    Returns a mapping of the selected RAC version and advertised options.
    No remote login is attempted. CLI declarations are not proof of server
    support, effective permissions or an implemented Salt write operation.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.capabilities scope=agent
    """
    if scope not in ("agent", "cluster"):
        raise _Invalid("Specify scope=agent or scope=cluster")
    client = _client(_bind(__opts__, profile, connection))
    return _queries.capabilities(client, scope)


def ensure(
    name,
    scope,
    credential=None,
    cluster=None,
    auth=None,
    bootstrap=False,
    read_only=None,
    os_user=None,
    profile=None,
    test=True,
    connection=None,
    write_policy="auto",
    auth_methods=None,
):
    """Register an administrator without rotating an existing password.

    Use ``scope=agent`` alone or ``scope=cluster`` with a cluster UUID. ``auth``
    names the current writer in Pillar. Supply a separate Pillar ``credential``
    whose user matches ``name``, or use ``os_user`` after bootstrap.

    To enable both methods explicitly supply ``auth_methods=[pwd, os]``
    with matching ``credential`` and ``os_user``. Omit ``read_only`` to
    leave an existing role unmanaged. Never use a shared password here.
    The first administrator requires ``bootstrap=True`` and a writable password
    account. An uncertain first write stops without sending new login credentials.
    Only agent administrators can be read-only. Returns the added name
    and scope or ``{}`` if compatible. ``test=True`` previews the change.

    ``write_policy=auto`` prefers versioned writes. Without list versions,
    RAC and the agent must both match Linux 8.3.27.1559 or Windows 8.5.1.1423.
    These writes require exclusive administration. Use ``strict`` to require
    versions or ``read_only`` for test mode only.
    Without list versions, ``read_only=True`` is refused even for agents.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.ensure name=auditor scope=agent auth=agent_admin credential=agent_auditor read_only=True test=True
    """
    _policy(write_policy, test)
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
            write_policy=write_policy,
            auth_methods=auth_methods,
        )


def remove(
    name,
    scope,
    cluster=None,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    write_policy="auto",
):
    """Remove an administrator by exact name from one authority.

    Use ``scope=agent`` alone or ``scope=cluster`` with a cluster UUID. ``auth``
    must name a different writable administrator in Pillar. Returns the removed
    name and scope, or ``{}`` if absent.

    Warning: Removal is irreversible. ``test=True`` checks the request without
    revoking access. The caller and last writer are protected. Without an
    explicit password method on the remaining writer, removal is refused.

    ``write_policy=auto`` prefers versioned writes. Without list versions,
    RAC and the agent must both match Linux 8.3.27.1559 or Windows 8.5.1.1423.
    These writes require exclusive administration. Use ``strict`` to require
    versions or ``read_only`` for test mode only.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_admin.remove name=auditor scope=agent auth=agent_admin test=True
    """
    _policy(write_policy, test)
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        _check(scope, cluster)
        return _admin.admin_absent(
            _client(profile), name, cluster, auth, test, write_policy=write_policy
        )
