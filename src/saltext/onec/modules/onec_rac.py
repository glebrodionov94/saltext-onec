"Legacy RAC spelling. New SLS should use resource-specific modules."

from saltext.onec.clients import admin as _admin
from saltext.onec.clients import infobase as _infobase
from saltext.onec.clients import rules as _rules
from saltext.onec.clients import session as _session
from saltext.onec.clients import settings as _settings
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.parser import rows as _rows  # noqa: F401
from saltext.onec.utils.transport import CommandError as _Failed  # noqa: F401
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_rac"
__opts__ = {}
__pillar__ = {}
_rule = _rules._rule
_plan = _rules._plan


def _run(args, profile=None):
    return _Client(__opts__, __pillar__, profile).run(args)


class _Legacy(_Client):
    def run(self, args):
        return _run(args, profile=self.profile)


def servers(cluster, auth=None, profile=None, connection=None):
    """List registered working servers."""
    profile = _bind(__opts__, profile, connection)
    return _settings.servers(
        _Legacy(__opts__, __pillar__, profile), cluster=cluster, auth=auth
    )


def sessions(cluster, infobase=None, auth=None, profile=None, connection=None):
    """List session UUIDs, optionally filtered by infobase UUID."""
    profile = _bind(__opts__, profile, connection)
    return _session.sessions(
        _Legacy(__opts__, __pillar__, profile),
        cluster=cluster,
        infobase=infobase,
        auth=auth,
    )


def terminate_session(
    cluster, session, confirm=None, auth=None, profile=None, connection=None
):
    """Terminate one session only when confirm repeats the exact UUID."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _session.terminate_session(
            _Legacy(__opts__, __pillar__, profile),
            cluster=cluster,
            session=session,
            confirm=confirm,
            auth=auth,
        )


def admins(cluster=None, auth=None, profile=None, connection=None):
    """List agent admins, or cluster admins when cluster is set."""
    profile = _bind(__opts__, profile, connection)
    return _admin.admins(
        _Legacy(__opts__, __pillar__, profile), cluster=cluster, auth=auth
    )


def admin_present(
    name,
    credential,
    cluster=None,
    auth=None,
    bootstrap=False,
    test=True,
    profile=None,
    connection=None,
):
    """Ensure a password administrator exists. Never rotate existing credentials."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _admin.admin_present(
            _Legacy(__opts__, __pillar__, profile),
            name=name,
            credential=credential,
            cluster=cluster,
            auth=auth,
            bootstrap=bootstrap,
            test=test,
        )


def admin_absent(
    name, cluster=None, auth=None, test=True, profile=None, connection=None
):
    """Remove a different administrator; protect the last writer and caller."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _admin.admin_absent(
            _Legacy(__opts__, __pillar__, profile),
            name=name,
            cluster=cluster,
            auth=auth,
            test=test,
        )


def infobases(cluster, auth=None, profile=None, connection=None):
    """List registrations, not physical databases."""
    profile = _bind(__opts__, profile, connection)
    return _infobase.infobases(
        _Legacy(__opts__, __pillar__, profile), cluster=cluster, auth=auth
    )


def infobase_info(cluster, infobase, auth=None, profile=None, connection=None):
    """Get non-secret connection identity and blocking settings."""
    profile = _bind(__opts__, profile, connection)
    return _infobase.infobase_info(
        _Legacy(__opts__, __pillar__, profile),
        cluster=cluster,
        infobase=infobase,
        auth=auth,
    )


def infobase_present(
    name,
    cluster,
    db_server,
    db_name,
    db_credential=None,
    create_database=False,
    locale="ru_RU",
    scheduled_jobs_deny=None,
    sessions_deny=None,
    descr=None,
    auth=None,
    test=True,
    profile=None,
    license_distribution=None,
    connection=None,
):
    """Register a PostgreSQL IB or create the DB explicitly. Never repoint an existing IB."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _infobase.infobase_present(
            _Legacy(__opts__, __pillar__, profile),
            name=name,
            cluster=cluster,
            db_server=db_server,
            db_name=db_name,
            db_credential=db_credential,
            create_database=create_database,
            locale=locale,
            scheduled_jobs_deny=scheduled_jobs_deny,
            sessions_deny=sessions_deny,
            descr=descr,
            auth=auth,
            test=test,
            license_distribution=license_distribution,
        )


def infobase_absent(
    name, cluster, infobase, auth=None, test=True, profile=None, connection=None
):
    """Unregister only by matching exact name and UUID. No database destruction."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _infobase.infobase_absent(
            _Legacy(__opts__, __pillar__, profile),
            name=name,
            cluster=cluster,
            infobase=infobase,
            auth=auth,
            test=test,
        )


def rules(cluster, server, auth=None, profile=None, connection=None):
    """List rules in RAC order (position 0 first)."""
    profile = _bind(__opts__, profile, connection)
    return _rules.rules(
        _Legacy(__opts__, __pillar__, profile),
        cluster=cluster,
        server=server,
        auth=auth,
    )


def rules_managed(
    cluster,
    server,
    desired,
    prune=False,
    auth=None,
    test=True,
    profile=None,
    connection=None,
):
    """Reconcile ordered rules, without applying cluster-wide changes implicitly."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _rules.rules_managed(
            _Legacy(__opts__, __pillar__, profile),
            cluster=cluster,
            server=server,
            desired=desired,
            prune=prune,
            auth=auth,
            test=test,
        )


def apply_rules(
    cluster, confirm, mode="partial", auth=None, profile=None, connection=None
):
    """Explicit cluster-wide activation, including pending rules on other servers."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        return _rules.apply_rules(
            _Legacy(__opts__, __pillar__, profile),
            cluster=cluster,
            confirm=confirm,
            mode=mode,
            auth=auth,
        )


def server_managed(
    cluster, server, settings, auth=None, test=True, profile=None, connection=None
):
    """Change only named settings on an existing server using cluster credentials."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _settings.server_managed(
            _Legacy(__opts__, __pillar__, profile),
            cluster=cluster,
            server=server,
            settings=settings,
            auth=auth,
            test=test,
        )


def cluster_managed(
    cluster, settings, agent_auth=None, test=True, profile=None, connection=None
):
    """Change an existing cluster with an agent credential, not a cluster credential."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        return _settings.cluster_managed(
            _Legacy(__opts__, __pillar__, profile),
            cluster=cluster,
            settings=settings,
            agent_auth=agent_auth,
            test=test,
        )
