import re

from .transport import SettingsError as _Invalid
from .validation import _text


def profile_entry(pillar, ref):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", _text(ref)):
        raise _Invalid("Invalid credential reference")
    try:
        entry = pillar.get("onec", {}).get("credentials", {}).get(ref)
    except (AttributeError, TypeError):
        raise _Invalid(
            "CREDENTIAL_INVALID: expected onec:credentials mapping"
        ) from None
    if not isinstance(entry, dict):
        raise _Invalid("Missing or invalid credential profile")
    return _text(entry.get("user")), entry


def credential(pillar, ref):
    user, entry = profile_entry(pillar, ref)
    pwd = entry.get("password")
    if (
        not isinstance(pwd, str)
        or not pwd
        or not pwd.isprintable()
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", pwd)
    ):
        raise _Invalid("Missing or unresolved password")
    return user, pwd
