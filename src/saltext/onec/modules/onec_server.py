"""1C server execution functions."""

from saltext.onec.clients import servers as _lifecycle
from saltext.onec.clients import settings as _settings
from saltext.onec.clients.common import _cluster, _one, _pick
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_server"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, auth=None, profile=None, connection=None):
    """List registered working servers."""
    profile = _bind(__opts__, profile, connection)
    return _public(_settings.servers(_client(profile), cluster, auth))


def info(cluster, server, auth=None, profile=None, connection=None):
    """Return the identified server and its current version."""
    profile = _bind(__opts__, profile, connection)
    client = _client(profile)
    row = _one(
        client,
        [
            "server",
            "info",
            _cluster(cluster),
            "--server=" + _id(server),
            *client.auth(auth),
        ],
        "server",
        server,
        allow_plain=True,
    )
    return _public(
        _pick(
            [row],
            "server agent-host agent-port cluster-port name port-range using dedicate-managers status enabled data-version "
            + " ".join(sorted(_settings._COUNTS["server"])),
        )[0]
    )


def update(
    cluster,
    server,
    settings,
    auth=None,
    profile=None,
    test=True,
    expected_data_version=None,
    connection=None,
):
    """Reconcile only named settings on an existing worker."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _settings.server_managed(
                _client(profile),
                cluster,
                server,
                _options(settings),
                auth,
                test,
                expected_data_version,
            )
        )


def ensure(
    cluster,
    agent_host,
    agent_port,
    port_range,
    auth=None,
    settings=None,
    profile=None,
    test=True,
    connection=None,
):
    """Register a normal working server, refusing configuration drift."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.present(
                _client(profile),
                cluster,
                agent_host,
                agent_port,
                port_range,
                auth,
                settings,
                test,
            )
        )


def remove(
    cluster,
    server,
    confirm,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Unregister an idle secondary server by confirmed UUID."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.absent(
                _client(profile),
                cluster,
                server,
                confirm,
                auth,
                test,
                wait_idle,
                drain_timeout,
                drain_interval,
                activity_scope,
            )
        )


def enable(cluster, server, auth=None, profile=None, test=True, connection=None):
    """Enable the specified working server without terminating sessions."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.enabled(_client(profile), cluster, server, auth, test)
        )


def disable(
    cluster,
    server,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    wait_idle=False,
    drain_timeout=120,
    drain_interval=5,
    activity_scope="cluster",
):
    """Disable the specified working server without terminating sessions."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _lifecycle.disabled(
                _client(profile),
                cluster,
                server,
                auth,
                test,
                wait_idle,
                drain_timeout,
                drain_interval,
                activity_scope,
            )
        )


def workload(cluster, server, auth=None, profile=None, connection=None):
    """Count activity of one worker; unknown ownership is never proof of idle."""
    return _lifecycle.workload(
        _client(_bind(__opts__, profile, connection)), cluster, server, auth
    )


def wait_idle(
    cluster,
    server,
    auth=None,
    profile=None,
    connection=None,
    drain_timeout=120,
    drain_interval=5,
):
    """Poll only: never reroute, terminate or disconnect clients."""
    return _lifecycle.wait_idle(
        _client(_bind(__opts__, profile, connection)),
        cluster,
        server,
        auth,
        drain_timeout,
        drain_interval,
    )
