"""1C limit execution functions."""

from saltext.onec.clients import policies as _api
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_limit"
__func_alias__ = {"list_": "list"}
__opts__ = {}
__pillar__ = {}


def list_(cluster, auth=None, profile=None, connection=None):
    """List resource limits for a cluster UUID.

    Return limit names, counter bindings, actions and metric thresholds.
    Rows retain flat strings and add typed ``settings`` for observation limits;
    other actions have an empty projection. Descriptions and error messages
    are omitted. ``auth`` names a cluster credential in Pillar.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_limit.list cluster=11111111-1111-4111-8111-111111111111 auth=cluster_root
    """
    profile = _bind(__opts__, profile, connection)
    return _api.inventory(
        _Client(__opts__, __pillar__, profile), "limit", cluster, auth
    )


def update(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Adjust thresholds on an existing observation-only limit.

    Pass non-negative integers in ``settings`` for the exact limit ``name``.
    Omitted thresholds are preserved. Only ``action: none`` is supported; the
    counter cannot be changed. ``auth`` names a Pillar credential. Return the
    updated name and typed ``fields`` (old/new for changed keys), or ``{}``
    after checking the binding even on a match. Incomplete metric snapshots
    block replacement. ``test=True`` only plans the update.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_limit.update cluster=11111111-1111-4111-8111-111111111111 name=observe settings='{duration: 120}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.reconcile(
            _Client(__opts__, __pillar__, profile),
            "limit",
            name,
            cluster,
            settings,
            auth,
            test,
        )


def ensure(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Create or update an observation-only resource limit.

    For creation, supply an existing ``counter``, ``action: none`` and a positive
    threshold in ``settings``. The counter must analyze each metric with a nonzero
    threshold. This limit does not interrupt work. ``auth`` names a Pillar
    credential. Return the created or updated name and typed ``fields``
    (old/new, sensitive values redacted), or ``{}`` if unchanged. ``test=True``
    only plans the change.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_limit.ensure cluster=11111111-1111-4111-8111-111111111111 name=observe settings='{counter: monitor, action: none, duration: 120}' auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.reconcile(
            _Client(__opts__, __pillar__, profile),
            "limit",
            name,
            cluster,
            settings,
            auth,
            test,
            create=True,
        )


def remove(name, cluster, confirm, auth=None, profile=None, test=True, connection=None):
    """Remove an observation-only resource limit.

    Warning: deletion stops monitoring this threshold. Repeat the exact ``name``
    in ``confirm``. Limits with actions other than ``none`` are protected.
    ``auth`` names a Pillar credential. Return the removed name or ``{}`` if
    already absent. ``test=True`` only plans removal.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_limit.remove cluster=11111111-1111-4111-8111-111111111111 name=observe confirm=observe auth=cluster_root test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _api.remove(
            _Client(__opts__, __pillar__, profile),
            "limit",
            name,
            cluster,
            confirm,
            auth,
            test,
        )
