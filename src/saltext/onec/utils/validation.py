from .transport import SettingsError as _Invalid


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
        raise _Invalid("Expected boolean")
    return value
