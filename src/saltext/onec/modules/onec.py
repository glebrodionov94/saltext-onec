"""1C Enterprise administration via locally configured platform binaries."""

import os

from saltext.onec.utils import capabilities as _capabilities
from saltext.onec.utils import discovery as _discovery
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.transport import connection as _connection
from saltext.onec.utils.transport import run as _execute

__virtualname__ = "onec"
__opts__ = {}


def _run(tool, args, profile=None):
    return _execute(_connection(__opts__, profile, tool=tool), tool, args)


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
