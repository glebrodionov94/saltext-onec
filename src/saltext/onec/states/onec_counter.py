"""1C counter states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_counter"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named counter managed."""
    return _apply(__salt__, __opts__, "onec_counter.update", locals())


def present(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named counter present."""
    return _apply(__salt__, __opts__, "onec_counter.ensure", locals())


def absent(name, confirm, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named counter absent."""
    return _apply(__salt__, __opts__, "onec_counter.remove", locals())
