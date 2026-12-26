"""1C infobase execution functions."""

from saltext.onec.clients import infobase as _ib
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_infobase"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, auth=None, profile=None, connection=None):
    """List registered infobases without disclosing connection secrets."""
    profile = _bind(__opts__, profile, connection)
    return _public(_ib.infobases(_client(profile), cluster, auth))


def info(cluster, infobase=None, name=None, auth=None, profile=None, connection=None):
    """Look up one IB by UUID or exact name."""
    profile = _bind(__opts__, profile, connection)
    client = _client(profile)
    if infobase is None:
        found = _ib.lookup(client, cluster, name, auth)
        if not found:
            raise _Invalid("RAC_NOT_FOUND: infobase not registered")
        infobase = found["infobase"]
    row = _ib.infobase_info(client, cluster, infobase, auth, allow_plain=True)
    if name is not None and row["name"] != name:
        raise _Invalid("RAC_IDENTITY_CONFLICT: infobase name mismatch")
    return _public(row)


def exists(name, cluster, auth=None, profile=None, connection=None):
    """False only for a successful inventory without this registration."""
    profile = _bind(__opts__, profile, connection)
    return _ib.lookup(_client(profile), cluster, name, auth) is not None


def ensure(
    name,
    cluster,
    db_server,
    db_name,
    db_credential=None,
    create_database=False,
    locale="ru_RU",
    scheduled_jobs_deny=None,
    sessions_deny=None,
    license_distribution=None,
    descr=None,
    auth=None,
    profile=None,
    test=True,
    dbms="PostgreSQL",
    verify_delays=None,
    connection=None,
):
    """Plan or ensure a PostgreSQL or MSSQLServer registration. No implicit database creation."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        args = locals().copy()
        args.pop("profile")
        args.pop("connection")
        return _public(_ib.infobase_present(_client(profile), **args))


def update(
    name,
    cluster,
    auth=None,
    scheduled_jobs_deny=None,
    sessions_deny=None,
    license_distribution=None,
    descr=None,
    infobase=None,
    profile=None,
    test=True,
    expected_data_version=None,
    connection=None,
):
    """Change only existing IB settings, without changing its database binding."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        args = locals().copy()
        args.pop("profile")
        args.pop("connection")
        return _public(_ib.update(_client(profile), **args))


def unregister(
    name, cluster, infobase, auth=None, profile=None, test=True, connection=None
):
    """Unregister exactly one IB without dropping its physical database."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _public(
            _ib.infobase_absent(_client(profile), name, cluster, infobase, auth, test)
        )
