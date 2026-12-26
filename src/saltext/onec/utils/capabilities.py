"""Parse the installed RAC help, not remote permissions or server compatibility."""

import re

from saltext.onec.utils.transport import SettingsError

_TOKEN = r"[a-z][a-z0-9-]*"
_MODE = re.compile(rf"({_TOKEN})[ \t]{{2,}}\S.*")
_GROUP = re.compile(rf"({_TOKEN})(?: \([a-z]+\))?")
_OPTION = re.compile(rf"--({_TOKEN})(?:=|\s|$)")


def modes(text):
    found = []
    for line in text.removeprefix("\ufeff").splitlines():
        match = _MODE.fullmatch(line.rstrip())
        if match:
            found.append(match[1])
    if "help" not in found or len(found) < 2 or len(set(found)) != len(found):
        raise SettingsError("RAC_HELP: unrecognized mode inventory")
    return sorted(item for item in found if item != "help")


def commands(text, mode):
    # Nested scopes may declare options *after* subcommands. Collect before resolving.
    fields = {(): set()}
    path = ()
    parents = set()
    started = False
    for raw in text.splitlines():
        line = raw.expandtabs(4).rstrip()
        token = line.lstrip(" ")
        indent = len(line) - len(token)
        group = _GROUP.fullmatch(token)
        if not started:
            started = bool(group and indent == 4 and group[1] == mode)
            continue
        if group and indent >= 4 and (indent - 4) % 8 == 0:
            depth = (indent - 4) // 8
            if depth > len(path):
                raise SettingsError("RAC_HELP: invalid command nesting")
            path = (*path[:depth], group[1])
            if path in fields:
                raise SettingsError("RAC_HELP: duplicate command")
            parents.add(path[:-1])
            fields[path] = set()
            continue
        opt = _OPTION.match(token)
        if opt and (indent == 4 or (indent >= 8 and indent % 8 == 0)):
            depth = 0 if indent == 4 else indent // 8
            if depth > len(path):
                raise SettingsError("RAC_HELP: option outside command")
            fields[path[:depth]].add(opt[1])
    result = {}
    for path in fields:
        if path and path not in parents:
            result[" ".join(path)] = sorted(
                set().union(*(fields[path[:i]] for i in range(len(path) + 1)))
            )
    if not result:
        raise SettingsError("RAC_HELP: no commands for requested mode")
    return result
