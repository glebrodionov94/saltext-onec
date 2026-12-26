"""Canonical RAC option names; Salt-facing keys use snake_case."""

from collections.abc import Mapping

from .transport import SettingsError


def options(data):
    if not isinstance(data, Mapping):
        raise SettingsError("INPUT_INVALID: expected a mapping")
    out = {}
    for key, value in data.items():
        if not isinstance(key, str) or not key:
            raise SettingsError("INPUT_INVALID: invalid option name")
        rac = key.replace("_", "-")
        if rac in out:
            raise SettingsError("INPUT_CONFLICT: repeated option after normalization")
        out[rac] = value
    return out


def public(value):
    if isinstance(value, list):
        return [public(item) for item in value]
    if isinstance(value, dict):
        return {key.replace("-", "_"): public(item) for key, item in value.items()}
    return value
