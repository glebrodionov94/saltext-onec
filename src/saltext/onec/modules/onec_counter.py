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
    """List counter settings without descriptions, filters or error messages."""
    profile = _bind(__opts__, profile, connection)
    return _api.inventory(
        _Client(__opts__, __pillar__, profile), "counter", cluster, auth
    )


def update(
    name, cluster, settings, auth=None, profile=None, test=True, connection=None
):
    """Update a named counter; defaults to plan only."""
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
    """Ensure a named counter; defaults to plan only."""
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
    """Remove a named counter; defaults to plan only."""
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
