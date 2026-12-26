"""Exact local operating system, RAC and agent combinations for unversioned writes."""

import sys


def qualified_build(client):
    """Return a qualified exact build or None; transport errors must propagate."""
    expected = {"linux": "8.3.27.1559", "win32": "8.5.1.1423"}.get(sys.platform)
    if expected is None or client.run(["--version"]).strip() != expected:
        return None
    if client.run(["agent", "version"]).strip() != expected:
        return None
    return expected
