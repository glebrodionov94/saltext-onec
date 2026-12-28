"""1C infobase execution functions."""

from saltext.onec.clients import infobase as _ib
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import write_policy as _policy
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_infobase"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def _public_changes(changes):
    """Never include free-form descriptions in preview, changes or Salt logs."""
    result = _public(changes)
    if isinstance(changes, _ib._RegistrationDiff):
        result["target"] = dict(changes.target)
    if "descr" in result:
        result["descr"] = {"changed": True}
    return result


def list_(cluster, auth=None, profile=None, connection=None):
    """List infobases registered in a cluster.

    Pass a ``cluster`` UUID and a cluster Pillar reference in ``auth``. Returns
    a list of infobase UUIDs and names without database credentials.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.list cluster="$C" auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _public(_ib.infobases(_client(profile), cluster, auth))


def info(cluster, infobase=None, name=None, auth=None, profile=None, connection=None):
    """Read an infobase registration by UUID or exact name.

    Within ``cluster``, supply ``infobase`` (UUID), ``name`` or both. If both
    are given they must match. ``auth`` names a cluster credential in Pillar.
    Returns database identity, registration settings and ``data_version``, not
    the password or description. ``settings`` contains only recognized boolean
    update arguments. Unversioned reads exclude ``license_distribution``
    from this projection. Flat fields retain the native values.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.info cluster="$C" name=ERP auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    if name is not None or infobase is None:
        _ib._text(name)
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
    """Check whether an infobase is registered under an exact name.

    Pass a ``cluster`` UUID and a cluster Pillar reference in ``auth``. Returns
    ``True`` for a match and ``False`` only after a successful inventory with no
    match. Ambiguous names and read failures raise errors. This does not check
    the physical database.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.exists name=ERP cluster="$C" auth=cluster_reader
    """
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
    write_policy="auto",
):
    """Register an infobase or reconcile its requested properties.

    Supply the ``cluster`` UUID, registration ``name``, ``db_server`` and
    ``db_name``. Use separate Pillar references for cluster ``auth`` and
    ``db_credential``. The latter is required for ``dbms=MSSQLServer``; the
    default DBMS is PostgreSQL. Existing registrations cannot be repointed.

    Returns creation details, property changes or ``{}`` if unchanged.
    ``target`` identifies the proposed binding on creation and the resolved
    registration on update. An error may include a verified partial change.
    Description changes are indicated without returning either value.
    ``test=True`` only plans. Database creation requires
    ``create_database=True``. After an uncertain result, check both RAC and the
    database before retrying; ``verify_delays`` controls read retries only.

    ``write_policy`` defaults to ``auto`` and uses the object version when
    available. With matching RAC and agent builds, Linux 8.3.27.1559
    allows these changes without a version:
    ``descr``, ``scheduled_jobs_deny`` and ``sessions_deny`` on a verified
    PostgreSQL registration.
    Windows 8.5.1.1423 allows these fields only for a verified
    MSSQLServer registration, not PostgreSQL.
    Unversioned updates require exclusive administration; conflict checks
    are not atomic. ``strict`` requires a version for updates. ``read_only``
    requires test mode. Creation is unchanged.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.ensure name=ERP cluster="$C" db_server=db.example.org db_name=erp db_credential=erp_db auth=cluster_admin create_database=False test=True
    """
    _policy(write_policy, test)
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        args = locals().copy()
        args.pop("profile")
        args.pop("connection")
        return _public_changes(_ib.infobase_present(_client(profile), **args))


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
    write_policy="auto",
):
    """Change selected properties without changing the database binding.

    Specify the exact ``name`` in ``cluster`` and at least one of
    ``scheduled_jobs_deny``, ``sessions_deny``, ``license_distribution`` or
    ``descr``. ``auth`` names a cluster credential in Pillar. Optionally pin the
    ``infobase`` UUID and ``expected_data_version`` from ``onec_infobase.info``.

    Returns a diff with the resolved ``target`` or ``{}`` if unchanged.
    Unpack a nonempty ``info.settings`` as individual keyword arguments.
    The ``descr`` diff contains
    only a ``changed`` flag, never either description. Preview with
    ``test=True`` before restricting sessions or jobs.

    ``write_policy`` defaults to ``auto`` and uses the object version when
    available. With matching RAC and agent builds, Linux 8.3.27.1559
    allows these changes without a version:
    ``descr``, ``scheduled_jobs_deny`` and ``sessions_deny`` on a verified
    PostgreSQL registration.
    Windows 8.5.1.1423 allows these fields only for a verified
    MSSQLServer registration, not PostgreSQL.
    Unversioned updates require exclusive administration; conflict checks
    are not atomic. ``strict`` requires a version for updates. ``read_only``
    requires test mode.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.update name=ERP cluster="$C" descr='ERP training' auth=cluster_admin test=True
    """
    _policy(write_policy, test)
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        args = locals().copy()
        args.pop("profile")
        args.pop("connection")
        return _public_changes(_ib.update(_client(profile), **args))


def unregister(
    name, cluster, infobase, auth=None, profile=None, test=True, connection=None
):
    """Remove an idle infobase registration without dropping its database.

    Pass the ``cluster`` UUID, exact ``name`` and matching ``infobase`` UUID.
    ``auth`` names a cluster administrator in Pillar. Returns the UUID under
    ``unregistered`` and the resolved ``target`` or ``{}`` if absent.

    Warning: Removing the registration is irreversible. Prevent new connections
    during maintenance. ``test=True`` checks activity without writing. No
    sessions are terminated and the database is neither cleared nor dropped.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_infobase.unregister name=ERP cluster="$C" infobase="$IB" auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        changes = _ib.infobase_absent(
            _client(profile), name, cluster, infobase, auth, test
        )
        if changes:
            changes["target"] = {
                "cluster": cluster.lower(),
                "name": name,
                "infobase": changes["unregistered"],
            }
        return _public(changes)
