"""Compatibility import; prefer saltext.onec.utils.transport."""

from saltext.onec.utils.transport import (
    CommandError,
    Connection,
    SettingsError,
    connection,
    run,
)

__all__ = ["CommandError", "Connection", "SettingsError", "connection", "run"]
