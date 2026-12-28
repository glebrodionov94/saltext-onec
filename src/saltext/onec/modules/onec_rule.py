"""1C rule execution functions."""

from saltext.onec.clients import rules as _rules
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.errors import InvocationError as _Input
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import _blocks
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.validation import _test
from saltext.onec.utils.validation import input_id as _input_id
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_rule"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, server, auth=None, profile=None, connection=None):
    """List assignment rules in RAC order, starting at position zero.

    Pass the ``cluster`` and ``server`` UUIDs and a cluster Pillar reference in
    ``auth``. Returns rule mappings with UUIDs, selectors, actions and
    priorities. Legacy lists may omit activation status and do not authorize
    writes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.list cluster="$C" server="$S" auth=cluster_reader
    """
    profile = _bind(__opts__, profile, connection)
    return _public(_rules.rules(_client(profile), cluster, server, auth))


def _selectors(client, cluster, server, auth, rules, allow_unversioned):
    """Normalize public selectors without assuming every RAC maps licensing to 0."""
    _input_id(cluster)
    _input_id(server)
    original = [_options(row) for row in rules]
    result = [dict(row) for row in original]
    verify = False
    for spec in result:
        if "object-type" in spec:
            if {"object-variant", "service"} & spec.keys():
                raise _Input("RULE_SELECTOR: mixed selectors")
            if spec["object-type"] == "LicenseService":
                verify = True
                del spec["object-type"]
                spec.update({"object-variant": "service", "service": "0"})
            elif spec["object-type"] != "":
                raise _Input("RULE_SELECTOR: unsupported object_type")
        if type(spec.get("service")) is int and spec["service"] >= 0:
            spec["service"] = str(spec["service"])
    _rules.validate_rules(result)
    initial = _rules.start_edit(client, cluster, server, auth, allow_unversioned)
    plain = initial is not None and initial[2] is None
    if plain:
        result = original
        _rules.validate_rules(result, plain=True)
    if verify:
        uid = _id(cluster)
        raw = client.run(["service", "list", "--cluster=" + uid, *client.auth(auth)])
        found = 0
        for row in _blocks(raw):
            named = row.get("descr", "").casefold() in {
                "сервис лицензирования",
                "licensing service",
                "license service",
            }
            if plain:
                service_name = row.get("name")
                if not service_name or "type" in row or row.get("cluster", uid) != uid:
                    raise _Invalid("RULE_SERVICE: unexpected legacy service inventory")
                if (service_name == "LicenseService") != named:
                    raise _Invalid("RULE_SERVICE: legacy licensing service mismatch")
                if named:
                    found += 1
                continue
            kind = row.get("type", "")
            if (
                row.get("cluster", uid) != uid
                or not kind.isascii()
                or not kind.isdecimal()
                or len(kind) > 9
                or str(int(kind)) != kind
            ):
                raise _Invalid("RULE_SERVICE: unexpected service inventory")
            if (kind == "0") != named:
                raise _Invalid("RULE_SERVICE: licensing service mismatch")
            if named:
                found += 1
        if found != 1:
            raise _Invalid("RULE_SERVICE: expected one verified licensing service")
    return result, initial


def _single(
    rule_type,
    object_type,
    object_variant,
    service,
    infobase_name,
    application_ext,
    priority,
):
    if object_type is None and object_variant is None:
        raise _Input("RULE_SELECTOR: explicitly specify object_type or object_variant")
    spec = {
        "rule_type": rule_type,
        "infobase_name": infobase_name,
        "application_ext": application_ext,
        "priority": priority,
    }
    for key, value in (
        ("object_type", object_type),
        ("object_variant", object_variant),
        ("service", service),
    ):
        if value is not None:
            spec[key] = value
    return spec


def info(cluster, server, rule, auth=None, profile=None, connection=None):
    """Find one assignment rule in a working server's inventory.

    Supply the ``cluster``, ``server`` and ``rule`` UUIDs. ``auth`` names a
    cluster credential in Pillar. Returns the matching rule mapping or raises if
    the rule is not on that server.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.info cluster="$C" server="$S" rule="$RULE" auth=cluster_reader
    """
    return _public(
        _rules.info(
            _client(_bind(__opts__, profile, connection)), cluster, server, rule, auth
        )
    )


def pending(cluster, server, auth=None, profile=None, connection=None):
    """List visible inactive rules on one working server.

    Supply the ``cluster`` and ``server`` UUIDs and a cluster Pillar reference
    in ``auth``. Returns rows with ``active=no`` from a versioned inventory. An
    empty list cannot rule out deletions or pending changes on other servers.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.pending cluster="$C" server="$S" auth=cluster_reader
    """
    return _public(
        _rules.pending(
            _client(_bind(__opts__, profile, connection)), cluster, server, auth
        )
    )


def reconcile(
    cluster,
    server,
    rules,
    prune=False,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    allow_unversioned=False,
):
    """Reconcile the complete ordered rule list for one working server.

    Pass the ``cluster`` and ``server`` UUIDs, a list of rule mappings in
    ``rules`` and a cluster Pillar reference in ``auth``. Returns ``old``,
    ``new`` and ``operations`` or ``{}`` if unchanged. ``test=True`` previews
    the edits. Activation is separate.

    Warning: ``prune=True`` permits irreversible deletion of unlisted rules.
    Edits are not atomic. After partial failure, ``PartialChangeError`` carries
    only verified ``rules.operations`` entries (action, UUID and position).
    Re-read the list after an error before retrying.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.reconcile cluster="$C" server="$S" rules='[{"rule_type":"auto","object_variant":"connection"}]' prune=False auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        if not isinstance(rules, list):
            raise _Input("Expected a list of rules")
        client = _client(profile)
        _test(prune)
        specs, initial = _selectors(
            client, cluster, server, auth, rules, allow_unversioned
        )
        return _public(
            _rules.rules_managed(
                client,
                cluster,
                server,
                specs,
                prune,
                auth,
                test,
                initial=initial,
            )
        )


def apply(cluster, confirm, mode="partial", auth=None, profile=None, connection=None):
    """Submit pending rule changes for the entire cluster.

    Warning: This operation is irreversible and has no dry run. Review pending
    changes on every server, including those made by other administrators. Even
    ``mode=partial`` is cluster-wide. Do not retry automatically.

    Set ``confirm`` independently to the canonical ``cluster`` UUID. ``auth``
    names a cluster administrator in Pillar. Returns the requested mode
    (``partial`` or ``full``) under ``submitted``, not proof of activation.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.apply cluster="${C:?}" confirm="${CONFIRM:?}" mode=partial auth=cluster_admin profile=lab
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
        _input_id(cluster)
        return _rules.apply_rules(_client(profile), cluster, confirm, mode, auth)


def ensure(
    cluster,
    server,
    rule_type,
    position=None,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    allow_unversioned=False,
):
    """Insert or move one assignment rule, preserving the order of other rules.

    For the selected cluster and server UUIDs, set ``rule_type`` to ``always``,
    ``auto`` or ``never``. Use ``object_type`` or ``object_variant``, not both.
    Omit the zero-based ``position`` to keep a match in place or append a new
    rule. ``auth`` names a cluster credential in Pillar.

    Conflicting actions or priorities for the same selector are refused. Returns
    the ordered changes and operations or ``{}``. ``test=True`` only plans;
    activation is separate.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.ensure cluster="$C" server="$S" rule_type=always object_type=LicenseService position=0 auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        client = _client(profile)
        _rules.validate_position(position)
        raw = _single(
            rule_type,
            object_type,
            object_variant,
            service,
            infobase_name,
            application_ext,
            priority,
        )
        (spec,), initial = _selectors(
            client, cluster, server, auth, [raw], allow_unversioned
        )
        return _public(
            _rules.ensure(
                client,
                cluster,
                server,
                spec,
                position=position,
                auth=auth,
                test=test,
                initial=initial,
            )
        )


def remove(
    cluster,
    server,
    rule_type,
    object_type=None,
    object_variant=None,
    service=None,
    infobase_name="",
    application_ext="",
    priority=0,
    auth=None,
    profile=None,
    test=True,
    connection=None,
    allow_unversioned=False,
):
    """Remove one exact assignment rule without activating cluster changes.

    For the selected cluster and server UUIDs, match ``rule_type``, an explicit
    ``object_type`` or ``object_variant`` selector, filters and ``priority``.
    ``auth`` names a cluster credential in Pillar. Duplicate matches are
    rejected. Returns the ordered changes and operations or ``{}`` if absent.

    Warning: Removal is irreversible. Rules have no owner marker. Verify the
    match with ``test=True`` before deleting it.

    ``allow_unversioned=True`` opts into experimental 8.5.1.1423 or
    Linux 8.3.27.1559 edits
    only when RAC rejects the version flag. Specify ``object_type`` as
    ``LicenseService`` or an empty string. Require exclusive administration:
    a second read is not an atomic guard. Never activates the changes.

    CLI Example:

    .. code-block:: bash

        salt-call --local onec_rule.remove cluster="$C" server="$S" rule_type=always object_type=LicenseService auth=cluster_admin test=True
    """
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        client = _client(profile)
        raw = _single(
            rule_type,
            object_type,
            object_variant,
            service,
            infobase_name,
            application_ext,
            priority,
        )
        (spec,), initial = _selectors(
            client, cluster, server, auth, [raw], allow_unversioned
        )
        return _public(
            _rules.remove(
                client, cluster, server, spec, auth=auth, test=test, initial=initial
            )
        )
