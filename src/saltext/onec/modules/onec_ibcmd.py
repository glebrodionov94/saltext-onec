"""Manage disposable, offline file infobases with the local IBCMD binary."""

from saltext.onec.clients import ibcmd as _client
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.transport import connection as _connection
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_ibcmd"
__opts__ = {}


def create_file(db_path, profile=None, connection=None):
    """Create a new file database; the target directory must not exist."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.create_file(
            _connection(__opts__, profile, tool="ibcmd"), db_path
        )


def dump_file(db_path, destination, profile=None, connection=None):
    """Export an offline single-file database to a new .dt file."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.dump_file(
            _connection(__opts__, profile, tool="ibcmd"), db_path, destination
        )


def restore_file(source, db_path, profile=None, connection=None):
    """Create a new database from a trusted .dt; never restore in place."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.restore_file(
            _connection(__opts__, profile, tool="ibcmd"), source, db_path
        )


def config_info(db_path, profile=None, connection=None):
    """Return configuration name, UUID and direct ConfigVersions entry count."""
    profile = _bind(__opts__, profile, connection)
    return _client.config_info(_connection(__opts__, profile, tool="ibcmd"), db_path)
