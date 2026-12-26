"""1C Enterprise administration via locally configured platform binaries."""

import os

from saltext.onec.utils import capabilities as _capabilities
from saltext.onec.utils import discovery as _discovery
from saltext.onec.utils.errors import InvocationError as _Invalid
from saltext.onec.utils.transport import CommandError as _CommandError
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.transport import connection as _connection
from saltext.onec.utils.transport import run as _execute

__virtualname__ = "onec"
__opts__ = {}


def _run(tool, args, profile=None):
    return _execute(_connection(__opts__, profile, tool=tool), tool, args)


def versions():
    """
    List local 1C installations in standard Linux or Windows directories.

    Return a list of dictionaries with ``version``, ``bin_dir`` and ``tools``,
    newest first. This scan neither selects a build nor runs any binaries.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec.versions
    """
    try:
        return _discovery.scan(_discovery.roots(), windows=os.name == "nt")
    except OSError:
        raise _CommandError(
            "PLATFORM_IO: unable to inspect installation directories"
        ) from None


def tools(profile=None, connection=None):
    """
    Check which tools are present in the selected local installation.

    Use a named ``profile`` or a ``connection`` mapping, not both. Return a
    mapping of tool names to file paths, with ``None`` for missing files.
    This check does not run the tools.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec.tools profile=primary
    """
    profile = _bind(__opts__, profile, connection)
    cfg = _connection(__opts__, profile)
    return {
        key: str(cfg.binary(key)) if cfg.binary(key).is_file() else None
        for key in _discovery.TOOLS
    }


def version(tool="rac", profile=None, connection=None):
    """
    Return the four-part version string of a local 1C tool.

    Set ``tool`` to ``rac`` (default), ``ras`` or ``ibcmd``. Select a trusted
    installation with ``profile`` or ``connection``, not both. This runs
    ``--version`` locally and does not check the remote server.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec.version tool=rac profile=primary
    """
    profile = _bind(__opts__, profile, connection)
    if tool not in ("rac", "ras", "ibcmd"):
        raise _Invalid("Expected rac, ras or ibcmd")
    value = _run(tool, ["--version"], profile=profile).strip()
    if not _discovery.VERSION.fullmatch(value):
        raise _CommandError("VERSION_INVALID: unexpected version output")
    return value


def capabilities(mode=None, profile=None, connection=None):
    """
    Read the commands and options advertised by the local RAC binary.

    Return the RAC version and available modes. Set ``mode`` to a listed mode
    to get its commands and their options instead of the mode list. Select a
    trusted installation with ``profile`` or ``connection``. Local help does
    not establish remote compatibility or permissions.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec.capabilities mode=cluster profile=primary
    """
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
