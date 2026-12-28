"""Manage disposable, offline file infobases with the local IBCMD binary.

Unexpected stderr invalidates even a zero exit status before publication.
"""

from saltext.onec.clients import ibcmd as _client
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.transport import connection as _connection
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_ibcmd"
__opts__ = {}


class _LocalConnection:
    """Resolve one binary on first use, after the client validates local paths."""

    def __init__(self, opts, profile):
        self.opts = opts
        self.profile = profile
        self.resolved = None

    def __getattr__(self, name):
        if self.resolved is None:
            self.resolved = _connection(self.opts, self.profile, tool="ibcmd")
        return getattr(self.resolved, name)


def create_file(db_path, profile=None, connection=None):
    """
    Create a disposable file infobase with local IBCMD.

    There is no test mode: this writes immediately. Set ``db_path`` to a new
    absolute local directory under an existing private parent. Even an empty
    target directory is refused. Return the directory ``path`` and the size
    of ``1Cv8.1CD`` in ``bytes``. Inspect the target after any failure.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_ibcmd.create_file db_path=/srv/ib-lab/empty profile=lab
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.create_file(_LocalConnection(__opts__, profile), db_path)


def dump_file(db_path, destination, profile=None, connection=None):
    """
    Export a copy of an offline file infobase to a new ``.dt`` file.

    There is no test mode: this writes immediately. Keep the trusted single-file
    infobase at ``db_path`` offline throughout. Use absolute local paths. The
    ``destination`` must be a new file outside the source directory, under a
    private parent. Return the dump ``path`` and size in ``bytes``. This does
    not verify that the dump can be restored.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_ibcmd.dump_file db_path=/srv/ib-lab/empty destination=/srv/ib-lab/first.dt profile=lab
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.dump_file(
            _LocalConnection(__opts__, profile), db_path, destination
        )


def restore_file(source, db_path, profile=None, connection=None):
    """
    Create a new file infobase from a trusted ``.dt`` archive.

    There is no test mode: this writes immediately. Use absolute local paths
    for ``source`` and ``db_path``. The target directory must not exist and
    its parent must be private. Never restore in place. Return the directory
    ``path`` and the size of ``1Cv8.1CD`` in ``bytes``, not an integrity check.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_ibcmd.restore_file source=/srv/ib-lab/first.dt db_path=/srv/ib-lab/restored profile=lab
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _client.restore_file(
            _LocalConnection(__opts__, profile), source, db_path
        )


def config_info(db_path, profile=None, connection=None):
    """
    Read configuration metadata from a copy of an offline file infobase.

    Set ``db_path`` to the absolute local directory of a trusted single-file
    infobase. Keep it offline and allow space for a temporary copy beside it.
    Return ``name``, ``id`` (configuration UUID) and ``metadata_count`` (direct
    entries in ``ConfigVersions``). An empty configuration has no name or UUID.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_ibcmd.config_info db_path=/srv/ib-lab/restored profile=lab
    """
    profile = _bind(__opts__, profile, connection)
    return _client.config_info(_LocalConnection(__opts__, profile), db_path)
