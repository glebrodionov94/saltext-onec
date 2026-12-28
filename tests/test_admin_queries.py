"""Read-only administrator queries against recorded RAC response shapes."""

from unittest.mock import Mock, call

import pytest

from saltext.onec.clients import admin_queries as queries
from saltext.onec.clients.rac import RacClient
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

CLUSTER = "abcdef01-1234-4321-8123-123456789abc"
VERSION = "data-version : 01"
ADMIN = "name : boss\nauth : pwd\nread-only : no\n\n"


def rac(*responses):
    pillar = {"onec": {"credentials": {"ref": {"user": "boss", "password": "fixture"}}}}
    client = RacClient({}, pillar)
    client.run = Mock(side_effect=responses)
    return client


def test_info_returns_only_safe_native_fields_for_exact_name():
    rows = (
        "name : other\n\nname : boss\nauth : pwd,os\nos-user : account\n"
        "read-only : yes\npassword-auth-from-localhost-only : no\n"
        "pwd : private\npublic-key : private\n\n"
    )
    client = rac(rows + VERSION)
    assert queries.info(client, "boss", CLUSTER, "ref") == {
        "name": "boss",
        "auth": "pwd,os",
        "os-user": "account",
        "read-only": "yes",
        "password-auth-from-localhost-only": "no",
    }
    client.run.assert_called_once_with(
        [
            "cluster",
            "admin",
            "list",
            "--cluster=" + CLUSTER,
            "--cluster-user=boss",
            "--cluster-pwd=fixture",
            "--get-data-version",
        ]
    )


def test_info_missing_and_exists_distinguish_absence():
    client = rac(VERSION, ADMIN + VERSION, ADMIN + VERSION)
    with pytest.raises(SettingsError, match="^ADMIN_NOT_FOUND:"):
        queries.info(client, "boss")
    assert queries.exists(client, "boss") is True
    assert queries.exists(client, "other") is False


@pytest.mark.parametrize(
    "reply",
    [
        "broken",
        ADMIN + ADMIN + VERSION,
        ADMIN.replace("boss", "Boss") + VERSION,
        CommandError("RAC_AUTH_AGENT: denied"),
    ],
)
@pytest.mark.parametrize("operation", [queries.info, queries.exists])
def test_lookup_never_masks_read_or_identity_errors(operation, reply):
    client = rac(reply)
    with pytest.raises((SettingsError, CommandError)):
        operation(client, "boss")
    assert client.run.call_count == 1


@pytest.mark.parametrize("operation", [queries.info, queries.exists])
def test_lookup_validates_name_even_for_empty_inventory(operation):
    client = rac(VERSION)
    with pytest.raises(InvocationError, match="Invalid RAC string"):
        operation(client, "")
    client.run.assert_not_called()


@pytest.mark.parametrize("auth", [None, "", " ", {}, "missing", "ref:private"])
def test_verify_requires_a_resolved_reference_before_io(auth):
    client = rac()
    expected = SettingsError if auth == "missing" else InvocationError
    with pytest.raises(expected, match="^CREDENTIAL_INVALID:"):
        queries.verify(client, auth)
    client.run.assert_not_called()


@pytest.mark.parametrize("pair", [("", "fixture"), ("boss", ""), ("boss", None)])
def test_verify_rejects_empty_credentials(pair):
    client = rac()
    client.credentials = Mock(return_value=pair)
    with pytest.raises(SettingsError, match="^CREDENTIAL_INVALID:"):
        queries.verify(client, "ref")
    client.run.assert_not_called()


@pytest.mark.parametrize("anonymous", [VERSION, ADMIN + VERSION])
def test_anonymous_access_never_sends_credentials(anonymous):
    client = rac(anonymous)
    with pytest.raises(SettingsError, match="^ADMIN_UNPROTECTED:"):
        queries.verify(client, "ref")
    client.run.assert_called_once_with(["agent", "admin", "list", "--get-data-version"])


@pytest.mark.parametrize("scope,cluster", [("agent", None), ("cluster", CLUSTER)])
@pytest.mark.parametrize("accepted", [True, False])
def test_verify_checks_protection_first_then_authenticates_once(
    scope, cluster, accepted
):
    denial = CommandError(f"RAC_AUTH_{scope.upper()}: denied")
    rows = ADMIN.replace("pwd", "pwd,os,public-key") + VERSION
    client = rac(denial, rows if accepted else denial)
    assert queries.verify(client, "ref", cluster) is accepted
    argv = [scope, "admin", "list"] + (["--cluster=" + CLUSTER] if cluster else [])
    assert client.run.call_args_list == [
        call([*argv, "--get-data-version"]),
        call(
            [
                *argv,
                f"--{scope}-user=boss",
                f"--{scope}-pwd=fixture",
                "--get-data-version",
            ]
        ),
    ]


def test_legacy_read_can_drop_only_the_unsupported_version_flag():
    legacy = VersionFlagUnsupported("RAC_VERSION_REQUIRED")
    client = rac(
        legacy,
        CommandError("RAC_AUTH_AGENT: denied"),
        legacy,
        "name : boss\nauth : pwd",
    )
    assert queries.verify(client, "ref") is True
    first, second, third, fourth = [c.args[0] for c in client.run.call_args_list]
    assert first == second + ["--get-data-version"]
    assert second == ["agent", "admin", "list"]
    assert third == fourth + ["--get-data-version"]
    assert fourth == second + ["--agent-user=boss", "--agent-pwd=fixture"]


@pytest.mark.parametrize("authenticated", [False, True])
@pytest.mark.parametrize(
    "failure",
    [
        CommandError("RAC_AUTH_CLUSTER: private"),
        CommandError("RAC_AUTH_AGENT_OTHER: private"),
        CommandError("RAC_FAILED: private"),
        SettingsError("RAC_ACCESS_DENIED: private"),
        "private",
    ],
)
def test_verify_inconclusive_errors_are_sanitized_without_retry(authenticated, failure):
    replies = [CommandError("RAC_AUTH_AGENT: denied")] if authenticated else []
    client = rac(*replies, failure)
    with pytest.raises(SettingsError, match="^ADMIN_UNCONFIRMED:") as exc:
        queries.verify(client, "ref")
    assert "private" not in str(exc.value)
    assert client.run.call_count == len(replies) + 1


@pytest.mark.parametrize(
    "rows",
    [
        "",
        ADMIN + ADMIN,
        ADMIN.replace("boss", "Boss"),
        ADMIN.replace("boss", "other"),
        "name : boss\n\n",
        ADMIN.replace("pwd", "os"),
        ADMIN.replace("pwd", "pwd,unknown"),
        ADMIN.replace("pwd", "pwd,pwd"),
        ADMIN.replace("pwd", "notpwd"),
    ],
)
def test_verify_rejects_unproven_password_identity(rows):
    client = rac(CommandError("RAC_AUTH_AGENT: denied"), rows + VERSION)
    with pytest.raises(SettingsError, match="^ADMIN_UNCONFIRMED:"):
        queries.verify(client, "ref")
    assert client.run.call_count == 2


@pytest.mark.parametrize(
    "methods", ["pwd|os", "pwd,os", "pwd", "os|pwd", "pwd|os|public-key"]
)
def test_verify_accepts_exact_password_method_in_native_lists(methods):
    client = rac(
        CommandError("RAC_AUTH_AGENT: denied"), ADMIN.replace("pwd", methods) + VERSION
    )
    assert queries.verify(client, "ref") is True


@pytest.mark.parametrize(
    "methods",
    [
        "",
        "pwd|",
        "|pwd",
        "pwd,,os",
        "pwd||os",
        "pwd| os",
        "pwd|os,public-key",
        "pwd|pwd",
        "os|notpwd",
    ],
)
def test_verify_rejects_malformed_auth_tokens(methods):
    client = rac(
        CommandError("RAC_AUTH_AGENT: denied"), ADMIN.replace("pwd", methods) + VERSION
    )
    with pytest.raises(SettingsError, match="^ADMIN_UNCONFIRMED:"):
        queries.verify(client, "ref")


HELP_83 = """
    {scope}
    admin
            list
            register
                --name=<name>
                --pwd=<name>
                --auth=pwd[,os]
                --os-user=<name>
            remove
                --name=<name>
        --{scope}-user=<name>
        --{scope}-pwd=<pwd>
"""
HELP_85 = """
    {scope}
    admin
            list
                --get-data-version
            register
                --name=<name>
                --pwd=<name>
                --public-key=<key>
                --auth=pwd[,os,public-key]
                --os-user=<name>
                --read-only=yes|no
                --password-auth-from-localhost-only=yes|no
                --data-version=<version>
            remove
                --name=<name>
                --data-version=<version>
        --{scope}-user=<name>
        --{scope}-pwd=<pwd>
"""


@pytest.mark.parametrize("scope", ["agent", "cluster"])
@pytest.mark.parametrize(
    "version,help_text,modern",
    [("8.3.27.1559", HELP_83, False), ("8.5.4.2072", HELP_85, True)],
)
def test_local_capabilities_only(scope, version, help_text, modern):
    client = rac(version + "\n")
    client.local_help = Mock(return_value=help_text.format(scope=scope))
    assert queries.capabilities(client, scope) == {
        "scope": scope,
        "rac_version": version,
        "data_version": modern,
        "password": True,
        "os_auth": True,
        "read_only": modern,
        "public_key": modern,
        "password_auth_from_localhost_only": modern,
    }
    client.run.assert_called_once_with(["--version"])
    client.local_help.assert_called_once_with(scope)


@pytest.mark.parametrize("index", [0, 1, 2])
def test_data_version_requires_all_three_admin_options(index):
    lines = HELP_85.format(scope="cluster").splitlines()
    del lines[[i for i, line in enumerate(lines) if "data-version" in line][index]]
    client = rac("8.5.4.2072")
    client.local_help = Mock(
        return_value="\n".join(lines) + "\n    update\n        --data-version=<version>"
    )
    assert queries.capabilities(client, "cluster")["data_version"] is False


def test_capabilities_observe_registration_options_not_version_or_auth_prose():
    client = rac("8.5.4.2072")
    client.local_help = Mock(
        return_value=HELP_85.format(scope="agent")
        .replace("--pwd=", "--other=")
        .replace("--os-user=", "--system=")
        .replace("--public-key=", "--key=")
    )
    result = queries.capabilities(client, "agent")
    for key in ("password", "os_auth", "public_key"):
        assert result[key] is False


@pytest.mark.parametrize("scope", [None, "Agent", "cluster admin", "--version", []])
def test_invalid_scope_before_local_probe(scope):
    client = rac()
    client.local_help = Mock()
    with pytest.raises(InvocationError, match="SCOPE_INVALID"):
        queries.capabilities(client, scope)
    client.run.assert_not_called()
    client.local_help.assert_not_called()


@pytest.mark.parametrize(
    "text",
    [
        "private",
        "    agent\n    version\n",
        HELP_83.format(scope="cluster"),
        HELP_85.format(scope="agent").replace(
            "            remove", "            unrelated"
        ),
    ],
)
def test_unrecognized_admin_help_is_not_a_negative_capability_report(text):
    client = rac("8.5.4.2072")
    client.local_help = Mock(return_value=text)
    with pytest.raises(SettingsError, match="RAC_HELP"):
        queries.capabilities(client, "agent")


def test_malformed_version_error_does_not_repeat_output():
    client = rac("private 8.5.4.2072")
    client.local_help = Mock(return_value=HELP_85.format(scope="agent"))
    with pytest.raises(CommandError, match="VERSION_INVALID") as exc:
        queries.capabilities(client, "agent")
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("cluster", [None, CLUSTER])
def test_generic_auth_denial_on_same_list_is_not_retried(cluster):
    client = rac(CommandError("RAC_AUTH: denied"), CommandError("RAC_AUTH: denied"))
    assert queries.verify(client, "ref", cluster) is False
    assert client.run.call_count == 2


@pytest.mark.parametrize("authenticated", [False, True])
def test_cluster_read_never_treats_agent_denial_as_cluster_denial(authenticated):
    replies = [CommandError("RAC_AUTH_CLUSTER: denied")] if authenticated else []
    client = rac(*replies, CommandError("RAC_AUTH_AGENT: denied"))
    with pytest.raises(SettingsError, match="^ADMIN_UNCONFIRMED:"):
        queries.verify(client, "ref", CLUSTER)
    assert client.run.call_count == len(replies) + 1


def test_anonymous_legacy_empty_list_stops_before_credentials():
    client = rac(VersionFlagUnsupported("RAC_VERSION_REQUIRED"), "")
    with pytest.raises(SettingsError, match="^ADMIN_UNPROTECTED:"):
        queries.verify(client, "ref")
    assert client.run.call_args_list == [
        call(["agent", "admin", "list", "--get-data-version"]),
        call(["agent", "admin", "list"]),
    ]
