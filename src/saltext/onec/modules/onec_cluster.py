"""1C cluster execution functions."""

from saltext.onec.clients import clusters as _lifecycle
from saltext.onec.clients import settings as _settings
from saltext.onec.clients.common import _cluster, _one, _pick
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import write_policy as _policy
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_cluster"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(profile=None, connection=None):
    """List clusters on the selected RAS.

    Use either a named ``profile`` or a non-secret ``connection`` mapping.
    Returns a list of cluster UUIDs and names with host and port when available.
    Verify the target UUID before making changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_cluster.list profile=primary
    """
    profile = _bind(__opts__, profile, connection)
    return _public(
        _pick(
            _rows(_client(profile).run(["cluster", "list"]), "cluster")[0],
            "cluster host port name",
        )
    )


def info(cluster, profile=None, connection=None):
    """Read one cluster by UUID on the selected RAS.

    Use ``cluster`` from ``onec_cluster.list`` on the same ``profile`` or
    ``connection``. Returns a mapping of cluster settings and ``data_version``.
    A missing version blocks strict updates; see ``onec_cluster.update``.

    Reuse nonempty typed ``settings`` for update, not the flat inventory.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_cluster.info cluster="$C" profile=primary
    """
    profile = _bind(__opts__, profile, connection)
    row = _one(
        _client(profile),
        ["cluster", "info", _cluster(cluster)],
        "cluster",
        cluster,
        allow_plain=True,
    )
    detail = _pick(
        [row],
        "cluster name host port data-version security-level load-balancing-mode kill-problem-processes kill-by-memory-with-dump allow-access-right-audit-events-recording "
        + " ".join(sorted(_settings._COUNTS["cluster"])),
    )[0]
    detail["settings"] = _settings._projection("cluster", row)
    return _public(detail)


def update(
    cluster,
    settings,
    agent_auth=None,
    profile=None,
    test=True,
    expected_data_version=None,
    connection=None,
    write_policy="auto",
):
    """Update selected settings on an existing cluster by UUID.

    Pass a ``settings`` mapping and an agent Pillar reference in ``agent_auth``,
    not a cluster credential. To guard a change, set ``expected_data_version``
    to the string from ``onec_cluster.info``. Changes to ``lifetime_limit`` are
    refused.

    Returns old and new values or ``{}`` if unchanged. ``test=True`` previews
    the change without writing.

    ``write_policy`` defaults to ``auto`` and uses the object version when
    available. With matching RAC and agent builds, Linux 8.3.27.1559
    allows these changes without a version:
    ``name``, ``expiration_timeout`` and ``load_balancing_mode``.
    Windows 8.5.1.1423 allows only ``name`` and ``expiration_timeout``.
    Unversioned updates require exclusive administration; conflict checks
    are not atomic. ``strict`` requires a version for updates. ``read_only``
    requires test mode.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_cluster.update cluster="$C" settings='{"expiration_timeout":120}' agent_auth=agent_admin test=True
    """
    _policy(write_policy, test)
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _settings.cluster_managed(
                _client(profile),
                cluster,
                _options(settings),
                agent_auth,
                test,
                expected_data_version,
                write_policy,
            )
        )


def ensure(name, host, port, agent_auth=None, profile=None, test=True, connection=None):
    """Create a cluster if both its name and endpoint are unused.

    Supply the exact ``name``, cluster ``host`` and integer ``port``.
    ``agent_auth`` names an agent credential in Pillar. Conflicting names or
    endpoints are rejected.

    Returns ``{}`` for a match or the creation details. ``test=True`` plans
    only; the new UUID is returned after verified creation.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_cluster.ensure name=Lab host=worker.example.org port=1641 agent_auth=agent_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _lifecycle.ensure(_client(profile), name, host, port, agent_auth, test)


def remove(name, cluster, confirm, auth=None, profile=None, test=True, connection=None):
    """Remove an empty, idle cluster with a single main server.

    Supply the exact ``name``, repeat the canonical ``cluster`` UUID in
    ``confirm`` and use a cluster Pillar reference for ``auth``. The last
    cluster is protected. Returns the removed UUID under ``removed`` or ``{}``
    if already absent.

    Warning: Removal is irreversible. ``test=True`` checks the inventory without
    removing the cluster.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_cluster.remove name=Lab cluster="$C" confirm="$C" auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _lifecycle.remove(_client(profile), name, cluster, confirm, auth, test)
