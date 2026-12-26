"""1C admin states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_admin"
__opts__ = {}
__salt__ = {}


def present(
    name,
    scope=None,
    credential=None,
    cluster=None,
    auth=None,
    bootstrap=False,
    read_only=False,
    os_user=None,
    profile=None,
    connection=None,
):
    """Create an administrator in one explicit scope."""
    return _apply(__salt__, __opts__, "onec_admin.ensure", locals(), scope="admin")


def absent(name, scope=None, cluster=None, auth=None, profile=None, connection=None):
    """Ensure absence of the specified administrator."""
    return _apply(__salt__, __opts__, "onec_admin.remove", locals(), scope="admin")
