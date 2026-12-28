"""Salt errors and shared RAC write-outcome classification."""

import re

try:
    from salt.exceptions import CommandExecutionError as SaltCommandError
    from salt.exceptions import SaltInvocationError as SaltInputError
except ModuleNotFoundError as exc:
    if exc.name != "salt":
        raise

    class SaltCommandError(Exception):
        """Permit pure unit tests in an environment without Salt."""

    class SaltInputError(Exception):
        """SaltInvocationError stand-in for tests without Salt."""


class InvocationError(SaltInputError, ValueError):
    """Invalid arguments supplied by the caller, not a platform failure."""


class SettingsError(SaltCommandError, ValueError):
    """Only use static diagnostic messages; never expose argument values."""


class VersionConflict(SettingsError):
    """Explicit RAC precondition refusal, not an ambiguous transport failure."""


class CommandError(SaltCommandError, RuntimeError):
    """Safe CLI diagnostic."""


class PartialChangeError(CommandError):
    """Only independently verified, allowlisted changes; never the pending plan."""

    def __init__(self, message, changes):
        super().__init__(message)
        self.changes = changes


class ExportDirectoryRequired(CommandError):
    """The platform appended the inventory filename to the requested --out."""


class VersionFlagUnsupported(CommandError):
    """The local CLI did not recognize the read-only version switch."""


_REFUSALS = frozenset(
    {
        "RAC_AUTH",
        "RAC_AUTH_AGENT",
        "RAC_AUTH_CLUSTER",
        "RAC_ACCESS_DENIED",
        "RAC_CONFLICT",
        "RAC_LICENSE_REQUIRED",
        "RAC_NOT_FOUND",
        "RAC_UNSUPPORTED",
        "RAC_SERVICE_CONNECTION",
        "RAC_VERSION_REQUIRED",
        "RAC_VERSION_CONFLICT",
    }
)


def is_refusal(exc):
    """An explicit refusal cannot be attributed to this caller by readback."""
    return str(exc).partition(":")[0] in _REFUSALS


# Codes allowed in public recovery metadata, never raw diagnostic text.
WRITE_ERRORS = frozenset(
    {
        "RAC_TIMEOUT",
        "RAC_IO",
        "RAC_SIGNAL",
        "RAC_DECODE",
        "RAC_STDERR",
        "RAC_OUTPUT_LIMIT",
        "RAS_UNAVAILABLE",
        "RAC_FAILED",
    }
)

# Diagnostics sent to Salt outputters and logs. A foreign exception may contain
# arguments or secrets even if it is wrapped in one of our exception classes.
_PUBLIC_CODES = (
    _REFUSALS
    | WRITE_ERRORS
    | frozenset(
        """
ADMIN_BUILD ADMIN_METHOD ADMIN_NOT_FOUND ADMIN_SCHEMA ADMIN_UNCONFIRMED
ADMIN_UNPROTECTED AGENT_CONFLICT AGENT_INVALID AGENT_INVENTORY AUTH_INVALID
CLUSTER_BUSY CLUSTER_CONFLICT CLUSTER_INVENTORY CLUSTER_MATCH CLUSTER_NOT_EMPTY
CLUSTER_PORT CLUSTER_PROTECTED CLUSTER_UNCONFIRMED CONFIRM_REQUIRED
CONNECTION_CONFLICT CONNECTION_ENCODING CONNECTION_INVALID COUNTER_BOUND
COUNTER_FILTER CREDENTIAL_INVALID DRAIN_INVALID DRAIN_TIMEOUT IB_BUSY IB_CHANGED
IBCMD_BUSY IBCMD_CONFIG IBCMD_DIRECTORY_REQUIRED IBCMD_EXISTS IBCMD_IO
IBCMD_LICENSE_CONTEXT IBCMD_OUTPUT IBCMD_PATH IBCMD_PUBLISH IBCMD_SOURCE IB_DBMS
IB_SCOPE IB_SESSIONS INCOMPLETE_CHECK INPUT_CONFLICT INPUT_INVALID INVALID_RESULT
LIFETIME_UNVERIFIED LIMIT_COUNTER LIMIT_INPUT LIMIT_PROTECTED MAIN_STATUS_UNKNOWN
MSSQL_AUTH MSSQL_DATABASE MSSQL_SERVER NO_ACTIVE_MAIN ONEC_BUSY
ONEC_LOCK_UNAVAILABLE PLATFORM_AMBIGUOUS PLATFORM_INVALID PLATFORM_IO
PLATFORM_NOT_FOUND POLICY_CONFIRM POLICY_CONFLICT POLICY_INPUT POLICY_MISSING
POLICY_SCHEMA POLICY_UNCONFIRMED PROFILE_ACL PROFILE_AMBIGUOUS PROFILE_BOUND
PROFILE_CASE PROFILE_CATEGORY PROFILE_CONFIRM PROFILE_CONFLICT PROFILE_HASH
PROFILE_INVALID PROFILE_MISSING PROFILE_MODE PROFILE_RESTRICT PROFILE_UNCONFIRMED
PROFILE_UNKNOWN PROFILE_UNSAFE RAC_ACCESS_DENIED RAC_BUILD RAC_FAILED RAC_HELP
RAC_IDENTITY_CONFLICT RAC_NOT_FOUND RAC_PARSE RAC_STDERR RAC_UNCONFIRMED
RAC_UNSUPPORTED RAC_VERSION_CONFLICT RAC_VERSION_REQUIRED READ_ONLY_UNVERIFIED
ROLE_CHANGE RULE_BUILD RULE_CONFLICT RULE_SCHEMA RULE_SELECTOR RULE_SERVICE
RULE_UNCONFIRMED SCOPE_INVALID SERVER_BUSY SERVER_CONFLICT SERVER_INVALID
SERVER_INVENTORY SERVER_MATCH SERVER_SCOPE SERVER_UNAVAILABLE SERVICE_ACTIVE
SERVICE_CASE SERVICE_CONFIRM SERVICE_DUPLICATE SERVICE_INPUT SERVICE_MISSING
SERVICE_SCHEMA SERVICE_SCOPE SERVICE_UNCONFIRMED SESSION_CONFLICT TOOL_INVALID
TOOL_MISSING VERIFY_DELAYS VERSION_INVALID VERSION_MISMATCH WORKLOAD_UNKNOWN
WRITE_POLICY
""".split()
    )
)
_HINTS = {
    "PROFILE_UNKNOWN": "check the selected connection profile",
    "PROFILE_AMBIGUOUS": "specify one profile",
    "RAC_VERSION_CONFLICT": "refresh the snapshot before another operation",
    "RAC_IDENTITY_CONFLICT": "verify the UUID and endpoint before retrying",
    "RAC_VERSION_REQUIRED": "this action requires data-version",
    "RAC_ACCESS_DENIED": "check administrator privileges",
    "RAC_UNCONFIRMED": "inspect actual state before retrying",
    "ADMIN_UNCONFIRMED": "inspect administrator access before retrying",
    "LIFETIME_UNVERIFIED": "refusing a potentially partial lifetime_limit change",
    "WRITE_POLICY": "use strict, auto, or read_only with test=True",
    "CONNECTION_CONFLICT": "choose either a profile or an inline connection",
    "ONEC_BUSY": "a local writer already holds the lock",
    "DRAIN_TIMEOUT": "idle state not confirmed",
    "SERVER_BUSY": "check active sessions and connections",
    "READ_ONLY_UNVERIFIED": "cannot guarantee read-only administrator access",
    "ROLE_CHANGE": "promotion and demotion are not supported",
}
_STATIC = {
    "Cluster sessions prevent this operation",
    "Existing writable administrator required",
    "Refusing to remove current or last writable administrator",
    "Refusing to overwrite an incompatible existing administrator",
    "Explicit bootstrap required for first administrator",
    "Expected canonical UUID",
    "Expected nonzero UUID",
    "Invalid RAC string",
    "Expected boolean",
    "Unsupported property",
    "Unsupported setting value",
}


def diagnostic(exc):
    """Never forward a raw exception body through state comments or health."""
    message = str(exc)
    if message in _STATIC:
        return message
    code, _, body = message.partition(":")
    if code not in _PUBLIC_CODES:
        return "ONEC_ERROR: check operation arguments, permissions and current state"
    progress = re.search(r"\b([0-9]{1,8} of [0-9]{1,8} steps verified)\b", body)
    if progress:
        return (
            f"{code}: {progress[1]}; possible partial change; re-read before retrying"
        )
    hint = _HINTS.get(code, "check operation arguments and current state")
    if "physical DB" in body:
        hint = "inspect registration and physical DB before retrying"
    reason = body.rpartition("write error: ")[2]
    if reason in WRITE_ERRORS:
        hint += "; write error: " + reason
    return f"{code}: {hint}"
