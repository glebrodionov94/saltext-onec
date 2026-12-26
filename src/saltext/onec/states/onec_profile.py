"""1C profile states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_profile"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Keep the named profile managed."""
    return _apply(__salt__, __opts__, "onec_profile.update", locals())


def present(name, cluster=None, auth=None, profile=None, connection=None):
    """Require an empty restrictive profile."""
    return _apply(__salt__, __opts__, "onec_profile.ensure", locals())


def acl_absent(
    name,
    category,
    entry,
    confirm,
    expected_data_version,
    cluster=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Revoke one confirmed ACL name or directory alias from this profile."""
    return _apply(__salt__, __opts__, "onec_profile.revoke", locals())


def absent(
    name,
    confirm,
    expected_data_version,
    cluster=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Remove an empty restrictive profile only when no infobases are registered."""
    return _apply(__salt__, __opts__, "onec_profile.remove", locals())


def acl_present(
    name,
    category,
    entry,
    digest,
    confirm,
    expected_data_version,
    cluster=None,
    auth=None,
    profile=None,
    connection=None,
):
    """Require one module or addin checksum on an existing list-mode profile."""
    return _apply(__salt__, __opts__, "onec_profile.ensure_hash", locals())
