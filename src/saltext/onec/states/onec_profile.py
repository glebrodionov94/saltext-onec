"""1C profile states."""

from saltext.onec.utils.state import apply as _apply

__virtualname__ = "onec_profile"
__opts__ = {}
__salt__ = {}


def managed(name, settings, cluster=None, auth=None, profile=None, connection=None):
    """Tighten selected permissions on an existing security profile.

    Only explicit ``false`` values are accepted in ``settings``. This does not
    clear ACLs or create a profile. Review affected applications before
    restricting permissions. ``test=True`` shows differences without writing.

    .. code-block:: yaml

        LabSandbox:
          onec_profile.managed:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - settings:
                priv: false
                config: false
    """
    return _apply(__salt__, __opts__, "onec_profile.update", locals())


def present(name, cluster=None, auth=None, profile=None, connection=None):
    """Create or verify an empty, restrictive security profile.

    ``name`` identifies the security profile, not the connection profile.
    Existing grants or role exceptions cause failure rather than being cleared.
    This state never assigns the profile to an infobase. ``test=True`` checks
    the profile without creating it.

    .. code-block:: yaml

        LabRestricted:
          onec_profile.present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
    """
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
    """Revoke one entry from an existing security profile in list mode.

    Use the exact ``entry`` name (alias for ``directory``) in ``confirm`` and
    set ``expected_data_version`` from the reviewed profile. Revocation can
    break applications using this permission. ``test=True`` checks the ACL
    without revoking access.

    .. code-block:: yaml

        LabSandbox:
          onec_profile.acl_absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - category: app
            - entry: RetiredLabTool
            - confirm: RetiredLabTool
            - expected_data_version: "0123abcd"
    """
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
    """Remove an empty restrictive profile only in a cluster without infobases.

    Repeat ``name`` in ``confirm`` and supply ``expected_data_version`` from
    the reviewed profile. Stop concurrent edits: RAC cannot check the version
    atomically on removal. ``test=True`` checks eligibility without deleting.

    .. code-block:: yaml

        RetiredLabSandbox:
          onec_profile.absent:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - confirm: RetiredLabSandbox
            - expected_data_version: "0123abcd"
    """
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
    """Grant one module or add-in checksum on an existing list-mode profile.

    Set ``category`` to ``module`` or ``addin`` and repeat ``entry`` in
    ``confirm``. Use the reviewed profile version and replace the example
    ``digest`` with a trusted canonical Base64 encoding of 32 bytes. This
    grants access; a different existing checksum is never overwritten.
    ``test=True`` checks the ACL without granting access.

    .. code-block:: yaml

        LabSandbox:
          onec_profile.acl_present:
            - cluster: 12345678-1234-4234-8234-123456789abc
            - auth: lab_cluster_admin
            - category: module
            - entry: LabComponent
            - confirm: LabComponent
            - digest: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
            - expected_data_version: "0123abcd"
    """
    return _apply(__salt__, __opts__, "onec_profile.ensure_hash", locals())
