"""Salt states for persistent RAC resources only."""

from saltext.onec.utils.targets import TargetError as _TargetError
from saltext.onec.utils.targets import resolve as _resolve
from saltext.onec.utils.targets import worker as _worker
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import SettingsError as _SettingsError
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import state_call as _state_call

__virtualname__ = "onec_rac"
__opts__ = {}
__salt__ = {}


def _state(fn, label, **params):
    return _state_call(__opts__, label, lambda: _apply(fn, label, params))


def _apply(fn, label, params):
    ret = {"name": label, "result": False, "changes": {}, "comment": ""}
    params["profile"] = _bind(
        __opts__, params.get("profile"), params.pop("connection", None)
    )
    test = __opts__.get("test", True)
    default_scope = (
        "agent"
        if fn in ("admin_present", "admin_absent") and params.get("cluster") is None
        else "cluster"
    )
    scope = params.pop("scope", None)
    if scope is None:
        scope = default_scope
    auto = scope == "cluster" and params.get("cluster") is None
    try:
        params["cluster"] = _resolve(
            __salt__, params.get("cluster"), scope, profile=params.get("profile")
        )
        auto_worker = False
        if fn in ("server_managed", "rules_managed"):
            auto_worker = params.get("server") is None
            params["server"] = _worker(
                __salt__,
                params["cluster"],
                params.get("server"),
                params.pop("agent_host"),
                params.pop("agent_port"),
                params.get("auth"),
                params.get("profile"),
            )
    except _TargetError as exc:
        ret["comment"] = str(exc)
        return ret
    try:
        changes = __salt__["onec_rac." + fn](test=test, **params)
    except (
        RuntimeError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        AttributeError,
    ) as exc:
        ret["comment"] = (
            str(exc)
            if type(exc) is ValueError
            and str(exc).startswith(
                ("Refusing ", "Explicit ", "Unexpected ", "Missing or ", "Ambiguous ")
            )
            else "Cannot confirm "
            + fn
            + "; check inputs, credentials and current RAC state before retrying"
        )
        if not test and fn == "infobase_present" and isinstance(exc, RuntimeError):
            ret["comment"] = (
                "Unconfirmed infobase operation: inspect registration and physical DB before another apply"
            )
        if not test and fn == "rules_managed" and isinstance(exc, RuntimeError):
            ret["comment"] = (
                "Possible partial rule change: inspect ordered rules and UUIDs before another apply"
            )
        if isinstance(exc, (_CommandError, _SettingsError)):
            ret["comment"] = str(exc) + (
                "; verify actual state before retrying"
                if not test and isinstance(exc, _CommandError)
                else ""
            )
        return ret
    ret["result"] = None if test and changes else True
    ret["changes"] = changes
    ret["comment"] = (
        ("Planned" if test else "Verified") if changes else "Already compliant"
    )
    if auto:
        ret["comment"] += " (cluster " + params["cluster"] + ")"
    if auto_worker:
        ret["comment"] += " (server " + params["server"] + ")"
    return ret


def admin_present(
    name,
    credential,
    cluster=None,
    auth=None,
    bootstrap=False,
    scope=None,
    profile=None,
    connection=None,
):
    return _state("admin_present", name, **locals())


def admin_absent(
    name, cluster=None, auth=None, scope=None, profile=None, connection=None
):
    return _state("admin_absent", name, **locals())


def infobase_present(
    name,
    cluster=None,
    db_server=None,
    db_name=None,
    db_credential=None,
    create_database=False,
    locale="ru_RU",
    scheduled_jobs_deny=None,
    sessions_deny=None,
    descr=None,
    auth=None,
    profile=None,
    license_distribution=None,
    connection=None,
):
    return _state("infobase_present", name, **locals())


def infobase_absent(
    name, cluster=None, infobase=None, auth=None, profile=None, connection=None
):
    return _state("infobase_absent", name, **locals())


def rules_managed(
    name,
    cluster=None,
    server=None,
    desired=None,
    prune=False,
    auth=None,
    profile=None,
    agent_host=None,
    agent_port=None,
    connection=None,
):
    return _state(
        "rules_managed",
        name,
        cluster=cluster,
        server=server,
        desired=desired,
        prune=prune,
        auth=auth,
        profile=profile,
        connection=connection,
        agent_host=agent_host,
        agent_port=agent_port,
    )


def server_managed(
    name,
    cluster=None,
    server=None,
    settings=None,
    auth=None,
    profile=None,
    agent_host=None,
    agent_port=None,
    connection=None,
):
    return _state(
        "server_managed",
        name,
        cluster=cluster,
        server=server,
        settings=settings,
        auth=auth,
        profile=profile,
        connection=connection,
        agent_host=agent_host,
        agent_port=agent_port,
    )


def cluster_managed(
    name, cluster=None, settings=None, agent_auth=None, profile=None, connection=None
):
    return _state(
        "cluster_managed",
        name,
        cluster=cluster,
        settings=settings,
        agent_auth=agent_auth,
        profile=profile,
        connection=connection,
    )
