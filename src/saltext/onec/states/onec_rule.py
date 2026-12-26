"""1C rule states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_rule"
__opts__ = {}
__salt__ = {}


def managed(
    name,
    rules,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    prune=False,
    auth=None,
    profile=None,
    connection=None,
):
    """Reconcile ordered rules; activation is a separate execution operation."""
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.reconcile",
        locals(),
        by_server=True,
        label_only=True,
    )
