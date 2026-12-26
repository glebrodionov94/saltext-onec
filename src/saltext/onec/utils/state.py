"""Salt state adapter. Resolve once per resource, never assume a failed read means absent."""

from .targets import TargetError, resolve, worker
from .transport import CommandError, SettingsError, bind
from .validation import write_policy
from .writer import state_call


def apply(
    salt, opts, fn, params, *, scope="cluster", by_server=False, label_only=False
):
    if "write_policy" in params:
        try:
            write_policy(params["write_policy"], opts.get("test", True))
        except SettingsError as exc:
            return {
                "result": False,
                "name": params["name"],
                "changes": {},
                "comment": str(exc),
            }
    return state_call(
        opts,
        params["name"],
        lambda: _apply(salt, opts, fn, params, scope, by_server, label_only),
    )


def _apply(salt, opts, fn, params, scope, by_server, label_only):
    args = dict(params)
    name = args["name"]
    if label_only:
        args.pop("name")
    ret = {"name": name, "result": False, "comment": "", "changes": {}}
    test = opts.get("test", True)
    if type(test) is not bool:
        ret["comment"] = "INPUT_INVALID: Salt test flag must be boolean"
        return ret
    profile = args["profile"] = bind(
        opts, args.get("profile"), args.pop("connection", None)
    )
    targets = []
    try:
        if scope is not None:
            if scope == "admin":
                scope = args.get("scope")
                if scope not in ("agent", "cluster"):
                    raise TargetError("Explicit scope=agent or scope=cluster required")
            args["cluster"] = resolve(salt, args.get("cluster"), scope, profile)
            if args["cluster"]:
                targets.append("cluster " + args["cluster"])
        if by_server:
            server, host, port = (
                args.get("server"),
                args.pop("agent_host"),
                args.pop("agent_port"),
            )
            if server is None and host is None and port is not None:
                host = name
            args["server"] = worker(
                salt, args["cluster"], server, host, port, args.get("auth"), profile
            )
            if fn == "onec_server.update" and server is None:
                args["expected_agent_host"] = host
                args["expected_agent_port"] = port
            targets.append("server " + args["server"])
        changes = salt[fn](test=test, **args)
        if not isinstance(changes, dict):
            raise TargetError("INVALID_RESULT: expected a change dictionary")
    except (CommandError, SettingsError, TargetError) as exc:
        ret["comment"] = str(exc)
        if not test and isinstance(exc, CommandError):
            ret["comment"] += "; check actual state before retrying"
        return ret
    except (RuntimeError, ValueError, TypeError, KeyError, OSError, AttributeError):
        ret["comment"] = "Unable to confirm " + fn + "; check inputs and current state"
        return ret
    ret["result"] = None if test and changes else True
    ret["changes"] = changes
    ret["comment"] = (
        ("Planned" if test else "Verified") if changes else "Already compliant"
    )
    if (
        not test
        and changes.get("reconciled_after_error")
        and changes.get("write_error")
    ):
        ret["comment"] = (
            "Verified by readback after "
            + changes["write_error"]
            + "; write not repeated"
        )
    if "write_policy" in params and changes.get("unversioned") is True:
        ret["changes"] = {
            key: value for key, value in changes.items() if key != "unversioned"
        }
        ret["comment"] += " (unversioned; exclusive administration required)"
    if test and changes.get("plan_only") is True:
        ret["changes"] = {
            key: value for key, value in changes.items() if key != "plan_only"
        }
        ret["comment"] = (
            "RAC_VERSION_REQUIRED: preview only; apply blocked without data-version"
        )
    if targets:
        ret["comment"] += " (" + ", ".join(targets) + ")"
    return ret
