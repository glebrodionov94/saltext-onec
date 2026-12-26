"""1C cluster execution functions."""

from saltext.onec.clients import clusters as _lifecycle
from saltext.onec.clients import settings as _settings
from saltext.onec.clients.common import _cluster, _one, _pick
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_cluster"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(profile=None, connection=None):
    """List available clusters on the selected RAS."""
    profile = _bind(__opts__, profile, connection)
    return _public(
        _pick(
            _rows(_client(profile).run(["cluster", "list"]), "cluster")[0],
            "cluster host port name",
        )
    )


def info(cluster, profile=None, connection=None):
    """Read settings and current data_version of the specified cluster."""
    profile = _bind(__opts__, profile, connection)
    row = _one(
        _client(profile),
        ["cluster", "info", _cluster(cluster)],
        "cluster",
        cluster,
        allow_plain=True,
    )
    return _public(
        _pick(
            [row],
            "cluster name host port data-version security-level load-balancing-mode kill-problem-processes kill-by-memory-with-dump allow-access-right-audit-events-recording "
            + " ".join(sorted(_settings._COUNTS["cluster"])),
        )[0]
    )


def update(
    cluster,
    settings,
    agent_auth=None,
    profile=None,
    test=True,
    expected_data_version=None,
    connection=None,
):
    """Reconcile settings on an existing cluster with agent authority."""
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
            )
        )


def ensure(name, host, port, agent_auth=None, profile=None, test=True, connection=None):
    """Create only if both cluster name and endpoint are unused."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _lifecycle.ensure(_client(profile), name, host, port, agent_auth, test)


def remove(name, cluster, confirm, auth=None, profile=None, test=True, connection=None):
    """Remove a confirmed non-last empty single-server cluster."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _lifecycle.remove(_client(profile), name, cluster, confirm, auth, test)
