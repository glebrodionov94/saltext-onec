"""1C agent states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_agent"
__opts__ = {}
__salt__ = {}


def managed(name, settings, auth=None, profile=None, connection=None):
    """Set authentication limits on the agent selected by the RAS connection.

    ``name`` is a label. Use positive integers in ``settings`` and an agent
    Pillar credential reference in ``auth``. Review the limits to avoid locking
    out administrators. ``test=True`` reports differences without writing.

    .. code-block:: yaml

        lab-agent-login-policy:
          onec_agent.managed:
            - profile: lab
            - auth: lab_agent_admin
            - settings:
                max_unsuccessful_agent_user_auth_attempts_count: 10
                agent_user_auth_lock_duration: 60
    """
    return _apply(
        __salt__, __opts__, "onec_agent.update", locals(), scope=None, label_only=True
    )
