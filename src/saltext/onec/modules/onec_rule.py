"""1C rule execution functions."""

from saltext.onec.clients import rules as _rules
from saltext.onec.clients.rac import RacClient as _Client
from saltext.onec.utils.normalization import options as _options
from saltext.onec.utils.normalization import public as _public
from saltext.onec.utils.parser import _blocks
from saltext.onec.utils.parser import canonical_id as _id
from saltext.onec.utils.transport import SettingsError as _Invalid
from saltext.onec.utils.transport import bind as _bind
from saltext.onec.utils.writer import writer as _writer

__virtualname__ = "onec_rule"
__opts__ = {}
__pillar__ = {}
__func_alias__ = {"list_": "list"}


def _client(profile):
    return _Client(__opts__, __pillar__, profile)


def list_(cluster, server, auth=None, profile=None, connection=None):
    """Read ordered assignment rules."""
    profile = _bind(__opts__, profile, connection)
    return _public(_rules.rules(_client(profile), cluster, server, auth))


def _selectors(client, cluster, auth, rules):
    """Normalize public selectors without assuming every RAC maps licensing to 0."""
    result = [_options(row) for row in rules]
    verify = False
    for spec in result:
        if "object-type" in spec:
            if {"object-variant", "service"} & spec.keys():
                raise _Invalid("RULE_SELECTOR: mixed selectors")
            if spec["object-type"] == "LicenseService":
                verify = True
                del spec["object-type"]
                spec.update({"object-variant": "service", "service": "0"})
            elif spec["object-type"] != "":
                raise _Invalid("RULE_SELECTOR: unsupported object_type")
        if type(spec.get("service")) is int and spec["service"] >= 0:
            spec["service"] = str(spec["service"])
    if verify:
        uid = _id(cluster)
        raw = client.run(["service", "list", "--cluster=" + uid, *client.auth(auth)])
        found = 0
        for row in _blocks(raw):
            kind = row.get("type", "")
            if (
                row.get("cluster", uid) != uid
                or not kind.isascii()
                or not kind.isdecimal()
                or len(kind) > 9
                or str(int(kind)) != kind
            ):
                raise _Invalid("RULE_SERVICE: unexpected service inventory")
            named = row.get("descr", "").casefold() in {
                "сервис лицензирования",
                "licensing service",
                "license service",
            }
            if (kind == "0") != named:
                raise _Invalid("RULE_SERVICE: licensing service mismatch")
            if named:
                found += 1
        if found != 1:
            raise _Invalid("RULE_SERVICE: expected one verified licensing service")
    return result


def _single(
    client,
    cluster,
    auth,
    rule_type,
    object_type,
    object_variant,
    service,
    infobase_name,
    application_ext,
    priority,
):
    if object_type is None and object_variant is None:
        raise _Invalid(
            "RULE_SELECTOR: explicitly specify object_type or object_variant"
        )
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
    return _selectors(client, cluster, auth, [spec])[0]


def info(cluster, server, rule, auth=None, profile=None, connection=None):
    """Read one rule by UUID within the selected worker."""
    return _public(
        _rules.info(
            _client(_bind(__opts__, profile, connection)), cluster, server, rule, auth
        )
    )


def pending(cluster, server, auth=None, profile=None, connection=None):
    """Visible inactive rules, not a complete log of pending cluster changes."""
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
):
    """Plan an ordered set; deletion requires prune=True."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        if not isinstance(rules, list):
            raise _Invalid("Expected a list of rules")
        client = _client(profile)
        return _public(
            _rules.rules_managed(
                client,
                cluster,
                server,
                _selectors(client, cluster, auth, rules),
                prune,
                auth,
                test,
            )
        )


def apply(cluster, confirm, mode="partial", auth=None, profile=None, connection=None):
    """Activate all pending changes in this cluster, not just one server."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__):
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
):
    """Insert or move one exact rule, preserving other rules and their order."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        client = _client(profile)
        spec = _single(
            client,
            cluster,
            auth,
            rule_type,
            object_type,
            object_variant,
            service,
            infobase_name,
            application_ext,
            priority,
        )
        return _public(
            _rules.ensure(
                client, cluster, server, spec, position=position, auth=auth, test=test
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
):
    """Remove only an exact unambiguous rule, without applying cluster changes."""
    profile = _bind(__opts__, profile, connection)
    with _writer(__opts__, test):
        client = _client(profile)
        spec = _single(
            client,
            cluster,
            auth,
            rule_type,
            object_type,
            object_variant,
            service,
            infobase_name,
            application_ext,
            priority,
        )
        return _public(
            _rules.remove(client, cluster, server, spec, auth=auth, test=test)
        )
