"""1C counter execution functions."""

from saltext.onec.clients import policies as _api
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_counter"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List resource counters for a cluster UUID.

    Return names, collection intervals, groups, filter types and metric flags.
    Each row retains flat strings and adds typed ``settings`` for updates.
    Descriptions and filter expressions are omitted. For a selected group,
    ``filter_type`` is inventory-only because its expression is private.
    ``auth`` names a cluster credential in Pillar.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_counter.list cluster=11111111-1111-4111-8111-111111111111 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _api.inventory(
        _Client(__opts__, __pillar__, profile), "counter", cluster, auth
    )


def update(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Update selected settings on an existing resource counter.

    Pass the exact ``name`` and a ``settings`` mapping. Omitted metric flags are
    preserved. Remove dependent limits before changing a counter; its selection
    cannot be changed here. ``auth`` names a Pillar credential. Return the updated
    name and typed ``fields`` (old/new for changed keys), or ``{}`` if
    unchanged. Incomplete metric snapshots block replacement, not a matching
    bound counter. ``test=True`` only plans the update.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_counter.update cluster=11111111-1111-4111-8111-111111111111 name=monitor settings='{collection_time: 60}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.reconcile(
            _Client(__opts__, __pillar__, profile),
            "counter",
            name,
            cluster,
            settings,
            auth,
            test,
        )


def ensure(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Create or update a named resource counter.

    For creation, supply ``collection_time``, ``group``, ``filter_type`` and at
    least one enabled metric in ``settings``. Selection filters require
    ``filter``. Changes to counters with dependent limits are refused. ``auth``
    names a Pillar credential. Return the created or updated name and typed
    ``fields`` (old/new, sensitive values redacted), or ``{}`` if unchanged.
    ``test=True`` only plans the change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_counter.ensure cluster=11111111-1111-4111-8111-111111111111 name=monitor settings='{collection_time: 60, group: users, filter_type: all, duration: true}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.reconcile(
            _Client(__opts__, __pillar__, profile),
            "counter",
            name,
            cluster,
            settings,
            auth,
            test,
            create=True,
        )


def remove(name, cluster, confirm, auth=None, profile=None, test=True, connection=None):
    """Remove a resource counter by exact name.

    Warning: deletion stops collection for this counter. Remove dependent limits
    first and repeat ``name`` in ``confirm``. ``auth`` names a cluster credential
    in Pillar. Return the removed name or ``{}`` if already absent. ``test=True``
    only plans removal.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_counter.remove cluster=11111111-1111-4111-8111-111111111111 name=monitor confirm=monitor auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.remove(
            _Client(__opts__, __pillar__, profile),
            "counter",
            name,
            cluster,
            confirm,
            auth,
            test,
        )
