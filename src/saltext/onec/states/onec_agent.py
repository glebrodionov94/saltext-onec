"""1C agent states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_agent"
__opts__ = {}
__salt__ = {}


def managed(name, settings, auth=None, profile=None, connection=None):
    """Configure auth limits on the selected RAS agent."""
    return _apply(
        __salt__, __opts__, "onec_agent.update", locals(), scope=None, label_only=True
    )
