"""1C Enterprise administration via locally configured platform binaries."""

import os

from saltext.onec.clients import ibcmd as _ibcmd
from saltext.onec.utils import capabilities as _capabilities
from saltext.onec.utils import discovery as _discovery
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.parser import rows as _rows
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.transport import connection as _connection
from saltext.onec.utils.transport import run as _execute
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec"
__opts__ = {}


def _run(tool, args, profile=None):
    return _execute(_connection(__opts__, profile, tool=tool), tool, args)


def _rac(*args, profile=None):
    endpoint = _connection(__opts__, profile).ras
    return _run("rac", [*args, endpoint], profile=profile)


def clusters(profile=None, connection=None):
    """List cluster identities without returning arbitrary RAC fields."""
    profile = _bind(__opts__, profile, connection)
    rows, _ = _rows(_rac("cluster", "list", profile=profile), "cluster")
    return [
        {k: row[k] for k in ("cluster", "name", "host", "port") if k in row}
        for row in rows
    ]


def _current(uid, profile):
    for row in clusters(profile=profile):
        if row["cluster"] == uid:
            return row["name"]
    raise _Invalid("Cluster not found")


def rename_cluster(cluster, name, test=True, profile=None, connection=None):
    """Plan by default. Write once only with test=False and read back by UUID."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        uid = _id(cluster)
        if (
            not isinstance(test, bool)
            or not isinstance(name, str)
            or not name
            or (name != name.strip() or not name.isprintable() or '"' in name)
        ):
            raise _Invalid("Invalid cluster name or test flag")
        old = _current(uid, profile)
        if old == name:
            return {}
        changes = {"name": {"old": old, "new": name}}
        if not test:
            try:
                _rac(
                    "cluster",
                    "update",
                    "--cluster=" + uid,
                    "--name=" + name,
                    profile=profile,
                )
            except _CommandError:
                changes["reconciled_after_error"] = True
            if _current(uid, profile) != name:
                raise _CommandError("Rename not confirmed")
        return changes


def dump_file(db_path, destination, profile=None, connection=None):
    """Legacy spelling. Use the same offline working-copy protections as onec_ibcmd."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        try:
            return _ibcmd.dump_file(
                _connection(__opts__, profile, tool="ibcmd"), db_path, destination
            )
        except _Invalid as exc:
            if str(exc).startswith("IBCMD_EXISTS:"):
                raise FileExistsError("Destination occupied") from None
            raise


def versions():
    """List installed platform directories without running discovered binaries."""
    return _discovery.scan(_discovery.roots(), windows=os.name == "nt")


def tools(profile=None, connection=None):
    """Report present and missing tools in an explicitly configured profile."""
    profile = _bind(__opts__, profile, connection)
    cfg = _connection(__opts__, profile)
    return {
        key: str(cfg.binary(key)) if cfg.binary(key).is_file() else None
        for key in _discovery.TOOLS
    }


def version(tool="rac", profile=None, connection=None):
    """Probe a configured tool's local version; not the remote server's version."""
    profile = _bind(__opts__, profile, connection)
    if tool not in ("rac", "ras", "ibcmd"):
        raise _Invalid("Expected rac, ras or ibcmd")
    value = _run(tool, ["--version"], profile=profile).strip()
    if not _discovery.VERSION.fullmatch(value):
        raise _CommandError("VERSION_INVALID: unexpected version output")
    return value


def capabilities(mode=None, profile=None, connection=None):
    """List modes or subcommands and advertised options for the configured local RAC."""
    profile = _bind(__opts__, profile, connection)
    build = version(tool="rac", profile=profile)
    modes = _capabilities.modes(_run("rac", ["help"], profile=profile))
    if mode is None:
        return {"version": build, "modes": modes}
    if not isinstance(mode, str) or mode not in modes:
        raise _Invalid("RAC_HELP: mode not listed by installed RAC")
    detail = _run("rac", ["help", mode], profile=profile)
    return {
        "version": build,
        "mode": mode,
        "commands": _capabilities.commands(detail, mode),
    }
