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


def present(
    name,
    rule_type,
    position=None,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Insert or move one exact rule, preserving other rules and their order."""
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.ensure",
        locals(),
        by_server=True,
        label_only=True,
    )


def absent(
    name,
    rule_type,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    cluster=None,
    server=None,
    agent_host=None,
    agent_port=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Remove only an exact unambiguous rule, without applying cluster changes."""
    return _apply(
        __salt__,
        __opts__,
        "onec_rule.remove",
        locals(),
        by_server=True,
        label_only=True,
    )
