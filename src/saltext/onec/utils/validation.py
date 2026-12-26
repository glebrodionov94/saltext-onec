from .errors import InvocationError
from .errors import SettingsError as _Invalid
from .parser import canonical_id


def input_id(value):
    """Use for caller selectors only, never for a UUID returned by RAC."""
    try:
        return canonical_id(value)
    except _Invalid:
        raise InvocationError(
            "INPUT_INVALID: expected a nonzero canonical UUID"
        ) from None


def _text(value, empty=False):
    if (
        not isinstance(value, str)
        or not value.isprintable()
        or value != value.strip()
        or '"' in value
        or (not empty and not value)
    ):
        raise _Invalid("Invalid RAC string")
    return value


def _test(value):
    if type(value) is not bool:
        raise InvocationError("INPUT_INVALID: expected boolean")
    return value


def write_policy(value, test):
    """Validate before target I/O. Read-only calls must explicitly preview."""
    _test(test)
    if type(value) is not str or value not in ("strict", "auto", "read_only"):
        raise InvocationError("WRITE_POLICY: expected strict, auto or read_only")
    if value == "read_only" and not test:
        raise InvocationError("WRITE_POLICY: read_only requires test=True")
