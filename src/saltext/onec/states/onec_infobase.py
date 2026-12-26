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
):
    """Register a database or reconcile explicitly managed properties."""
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
):
    """Manage an existing registration, never create a new database."""
    return _apply(__salt__, __opts__, "onec_infobase.update", locals())


def absent(name, infobase, cluster=None, auth=None, profile=None, connection=None):
    """Unregister by verified name and UUID. No DROP DATABASE."""
    return _apply(__salt__, __opts__, "onec_infobase.unregister", locals())
