"""Declarative 1C cluster properties."""

from saltext.onec.utils.targets import TargetError as _TargetError
from saltext.onec.utils.targets import resolve as _resolve
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import SettingsError as _SettingsError
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import state_call as _state_call

__virtualname__ = "onec"
__opts__ = {}
__salt__ = {}


def cluster_named(name, cluster=None, profile=None, connection=None):
    """Enforce a name on an existing cluster identified by UUID."""
    return _state_call(
        __opts__,
        name,
        lambda: _rename(name, cluster, _bind(__opts__, profile, connection)),
    )


def _rename(name, cluster, profile):
    ret = {"name": name, "changes": {}, "result": False, "comment": ""}
    test = __opts__.get("test", True)
    auto = cluster is None
    try:
        cluster = _resolve(__salt__, cluster, profile=profile)
    except _TargetError as exc:
        ret["comment"] = str(exc)
        return ret
    try:
        changes = __salt__["onec.rename_cluster"](
            cluster, name, test=test, profile=profile
        )
    except (_CommandError, _SettingsError) as exc:
        ret["comment"] = str(exc)
        return ret
    except (ValueError, RuntimeError, KeyError, TypeError):
        ret["comment"] = (
            "Cannot confirm cluster name. Check UUID, tools and RAS before retrying."
        )
        return ret
    ret["changes"] = changes
    ret["result"] = None if changes and test else True
    ret["comment"] = (
        ("Rename planned" if test else "Rename verified")
        if changes
        else "Already named"
    )
    if auto:
        ret["comment"] += " (cluster " + cluster + ")"
    return ret
