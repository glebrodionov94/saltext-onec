"""1C rule execution functions."""

from saltext.onec.clients import rules as _rules
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_rule"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, server, auth=None, profile=None, connection=None):
    """Read ordered assignment rules."""
    profile = _bind(__opts__, profile, connection)
    return _public(_rules.rules(_client(profile), cluster, server, auth))


def reconcile(
    cluster,
    server,
    rules,
    prune=False,
    auth=None,
    profile=None,
    test=True,
    connection=None,
):
    """Plan an ordered set; deletion requires prune=True."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        if not isinstance(rules, list):
            raise _Invalid("Expected a list of rules")
        return _public(
            _rules.rules_managed(
                _client(profile),
                cluster,
                server,
                [_options(row) for row in rules],
                prune,
                auth,
                test,
            )
        )


def apply(cluster, confirm, mode="partial", auth=None, profile=None, connection=None):
    """Activate all pending changes in this cluster, not just one server."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _rules.apply_rules(_client(profile), cluster, confirm, mode, auth)
