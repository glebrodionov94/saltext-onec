"""1C infobase states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_infobase"
__opts__ = {}
__salt__ = {}


def present(
    name,
    db_server,
    db_name,
    cluster=None,
    db_credential=None,
    create_database=False,
    locale="ru_RU",
    scheduled_jobs_deny=None,
    sessions_deny=None,
    license_distribution=None,
    descr=None,
    auth=None,
    profile=None,
    dbms="PostgreSQL",
    verify_delays=None,
    connection=None,
    write_policy="auto",
):
    """Register an infobase or reconcile its explicit properties without repointing it.

    ``db_server`` and ``db_name`` identify the database. Use separate Pillar
    references for ``db_credential`` and cluster ``auth``. PostgreSQL is the
    default; ``MSSQLServer`` requires a SQL login. Back up the target: even
    with ``create_database: false``, registration can modify its contents.
    ``test=True`` previews RAC changes without registering or creating a database.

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

    .. code-block:: yaml

        LabLedger:
          onec_infobase.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - db_server: pg.example.org
            - db_name: lab_ledger
            - db_credential: lab_db_login
            - create_database: false
            - scheduled_jobs_deny: true
    """
    return _apply(__salt__, __opts__, "onec_infobase.ensure", locals())


def managed(
    name,
    cluster=None,
    auth=None,
    scheduled_jobs_deny=None,
    sessions_deny=None,
    license_distribution=None,
    descr=None,
    infobase=None,
    profile=None,
    expected_data_version=None,
    connection=None,
    write_policy="auto",
):
    """Update selected properties of an existing infobase registration.

    Specify at least one of ``descr``, ``sessions_deny``, ``scheduled_jobs_deny``
    or ``license_distribution``. Pin ``infobase`` to its UUID and optionally
    supply ``expected_data_version`` from its info. Denying sessions can block
    users. ``test=True`` previews changes without updating the registration.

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

    .. code-block:: yaml

        LabLedger:
          onec_infobase.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - infobase: 22345678-1234-4234-8234-123456789abc
            - descr: Training ledger
    """
    return _apply(__salt__, __opts__, "onec_infobase.update", locals())


def absent(name, infobase, cluster=None, auth=None, profile=None, connection=None):
    """Unregister an idle infobase without dropping or clearing its database.

    The exact name and ``infobase`` UUID must match. Unregistration removes
    cluster access. Prevent new connections during maintenance; this state
    never terminates sessions. ``test=True`` checks sessions and connections
    for the target without unregistering it.

    .. code-block:: yaml

        RetiredLabLedger:
          onec_infobase.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - infobase: 22345678-1234-4234-8234-123456789abc
    """
    return _apply(__salt__, __opts__, "onec_infobase.unregister", locals())
