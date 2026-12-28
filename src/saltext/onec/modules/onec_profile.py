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
    """List security profiles for a cluster UUID.

    Return names and restriction flags, without descriptions or ACL entries. Use
    ``auth`` for the Pillar credential name and ``profile`` for the connection
    profile, not the security profile.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.list cluster=11111111-1111-4111-8111-111111111111 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _api.inventory(
        _Client(__opts__, __pillar__, profile), "profile", cluster, auth
    )


def update(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Tighten selected permissions on an existing security profile.

    Set only explicit ``false`` values in ``settings``. Use the exact security
    profile ``name`` and a Pillar reference for ``auth``. Warning: applying
    restrictions can break dependent applications. Return the updated name and
    typed ``fields`` (old/new for changed flags), or ``{}`` if unchanged.
    Check visible list-mode ACLs before and after a write. ``test=True`` only
    plans the change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.update cluster=11111111-1111-4111-8111-111111111111 name=Restricted settings='{config: false, priv: false}' auth=cluster_root test=True
    """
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
    """Create or verify a restrictive security profile with empty access lists.

    Pass the exact profile ``name`` and a Pillar credential name in ``auth``.
    Reject existing grants or role exceptions rather than overwrite them. Return
    the created name or ``{}`` if already restrictive. ``test=True`` only plans
    creation. This does not assign the profile to an infobase.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.ensure cluster=11111111-1111-4111-8111-111111111111 name=Restricted auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _security.ensure(
            _Client(__opts__, __pillar__, profile), name, cluster, auth, test
        )


def info(name, cluster, auth=None, profile=None, connection=None):
    """Inspect a security profile by exact name and cluster UUID.

    Return restriction flags, access modes and the profile ``data_version``,
    excluding descriptions and role lists. ``settings`` contains only flags
    already set to false; true flags cannot be granted by ``update``. An empty
    projection is not an update request. Use the profile version, not the
    cluster version, for guarded changes. ``auth`` names a Pillar credential.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.info cluster=11111111-1111-4111-8111-111111111111 name=Restricted auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _security.info(_Client(__opts__, __pillar__, profile), name, cluster, auth)


def acl(name, cluster, category, auth=None, profile=None, connection=None):
    """List entries in one security profile access list.

    Choose a ``category`` in list mode: ``directory``, ``app``, ``com``,
    ``addin``, ``module`` or ``inet``. Return sorted names or directory aliases
    and the profile ``data_version``, not paths or masks. ``auth`` names a Pillar
    credential.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.acl cluster=11111111-1111-4111-8111-111111111111 name=Restricted category=app auth=cluster_root
    """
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
    """Revoke one grant from a security profile access list.

    Warning: revoking access can disrupt applications. Repeat the exact ``entry``
    name or directory alias in ``confirm`` and use the profile version from
    ``onec_profile.acl`` for ``expected_data_version``. ``auth`` names a Pillar
    credential. Return the revoked entry and category, or ``{}`` if absent.
    Check other visible list-mode ACLs for drift. ``test=True`` only plans
    revocation.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.revoke cluster=11111111-1111-4111-8111-111111111111 name=Restricted category=app entry=OldTool confirm=OldTool expected_data_version=0123abcd auth=cluster_root test=True
    """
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
    """Remove an empty restrictive profile from a cluster with no infobases.

    Warning: RAC cannot check the version atomically on deletion. Stop competing
    writers before applying. Repeat ``name`` in ``confirm`` and pass the profile
    version from ``onec_profile.info`` as ``expected_data_version``. ``auth``
    names a Pillar credential. Return the removed name or ``{}`` if absent.
    ``test=True`` only plans removal.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.remove cluster=11111111-1111-4111-8111-111111111111 name=Restricted confirm=Restricted expected_data_version=0123abcd auth=cluster_root test=True
    """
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
    """Grant access to one module or add-in by checksum in list mode.

    Warning: this grants code execution rights. Verify the trusted ``digest``
    (canonical Base64 of 32 bytes); the example is a placeholder. Set ``category``
    to ``module`` or ``addin``, repeat ``entry`` in ``confirm`` and pass the
    reviewed ACL snapshot version as ``expected_data_version``. ``auth`` names a
    Pillar credential. Return the grant and category or ``{}`` for a match. Never
    replace a different grant. Check other visible list-mode ACLs for drift.
    ``test=True`` only plans the change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_profile.ensure_hash cluster=11111111-1111-4111-8111-111111111111 name=Restricted category=module entry=ReportTool digest=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= confirm=ReportTool expected_data_version=0123abcd auth=cluster_root test=True
    """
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
