"""1C limit states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_limit"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named limit managed."""
    return _apply(__salt__, __opts__, "onec_limit.update", locals())


def present(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named limit present."""
    return _apply(__salt__, __opts__, "onec_limit.ensure", locals())


def absent(name, confirm, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named limit absent."""
    return _apply(__salt__, __opts__, "onec_limit.remove", locals())
