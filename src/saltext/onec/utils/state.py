"""Salt state adapter. Resolve once per resource, never assume a failed read means absent."""

import re
from copy import deepcopy

from .errors import (
    WRITE_ERRORS,
    PartialChangeError,
    SaltCommandError,
    SaltInputError,
    diagnostic,
)
from .targets import TargetError, resolve, worker
from .transport import CommandError, SettingsError, bind
from .validation import write_policy
from .writer import state_call

_META = {
    "plan_only",
    "unversioned",
    "reconciled_after_error",
    "reconciled_without_uuid",
    "write_error",
}
_RESERVED = _META | {"changes", "result", "comment"}

_PRIVATE = {"password", "passwd", "pwd", "token", "secret", "private_key", "argv"}


def _check_payload(value, *, root=False):
    """Reject non-data values and credential-bearing keys even in nested changes."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TargetError("INVALID_RESULT: expected a string key")
            label = re.sub(r"[-_\s]+", "_", key.strip().casefold())
            if label in _RESERVED and not (root and key in _META):
                raise TargetError("INVALID_RESULT: unexpected reserved change key")
            if label in _PRIVATE or any(
                label.endswith("_" + field) for field in _PRIVATE
            ):
                raise TargetError("INVALID_RESULT: private fields in change data")
            _check_payload(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_payload(item)
    elif value is not None and not isinstance(value, (bool, int, float, str)):
        raise TargetError("INVALID_RESULT: unexpected value in change data")


def _check_changes(changes, test, *, require_version=False):
    """Reject state envelopes, malformed control flags and empty plans."""
    if not isinstance(changes, dict):
        raise TargetError("INVALID_RESULT: expected an execution change dictionary")
    if not changes:
        return
    _check_payload(changes, root=True)
    if not changes.keys() - _META or any(
        changes[k] is not True for k in (_META - {"write_error"}) & changes.keys()
    ):
        raise TargetError("INVALID_RESULT: invalid change metadata")
    if require_version and "unversioned" in changes:
        raise TargetError("INVALID_RESULT: expected a versioned change")
    if "plan_only" in changes and (not test or "unversioned" in changes):
        raise TargetError("INVALID_RESULT: unexpected preview metadata")
    if "reconciled_after_error" in changes and test:
        raise TargetError("INVALID_RESULT: unexpected write in preview")
    if "write_error" in changes and (
        not changes.get("reconciled_after_error")
        or not isinstance(changes["write_error"], str)
        or changes["write_error"] not in WRITE_ERRORS
    ):
        raise TargetError("INVALID_RESULT: unexpected recovery metadata")


def apply(
    salt, opts, fn, params, *, scope="cluster", by_server=False, label_only=False
):
    if "write_policy" in params:
        try:
            write_policy(params["write_policy"], opts.get("test", True))
        except (SettingsError, SaltInputError) as exc:
            return {
                "result": False,
                "name": params["name"],
                "changes": {},
                "comment": diagnostic(exc),
            }
    return state_call(
        opts,
        params["name"],
        lambda: _apply(salt, opts, fn, params, scope, by_server, label_only),
    )


def _apply(salt, opts, fn, params, scope, by_server, label_only):
    args = deepcopy(params)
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
            if (
                server is None
                and host is None
                and port is not None
                and not fn.startswith("onec_rule.")
            ):
                host = name
            args["server"] = worker(
                salt, args["cluster"], server, host, port, args.get("auth"), profile
            )
            if (
                fn
                in ("onec_server.update", "onec_server.enable", "onec_server.disable")
                and server is None
            ):
                args["expected_agent_host"] = host
                args["expected_agent_port"] = port
            targets.append("server " + args["server"])
        changes = salt[fn](test=test, **args)
        _check_changes(
            changes,
            test,
            require_version=(
                params.get("write_policy") == "strict"
                or params.get("expected_data_version") is not None
            ),
        )
    except TargetError as exc:
        ret["comment"] = str(exc)
        return ret
    except (SaltCommandError, SaltInputError) as exc:
        ret["comment"] = diagnostic(exc)
        if not test and isinstance(exc, PartialChangeError):
            try:
                _check_changes(
                    exc.changes,
                    False,
                    require_version=(
                        params.get("write_policy") == "strict"
                        or params.get("expected_data_version") is not None
                    ),
                )
            except TargetError:
                ret["comment"] = (
                    "INVALID_RESULT: invalid partial change; inspect actual state"
                )
                return ret
            ret["changes"] = deepcopy(exc.changes)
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
