"""Canonical RAC option names; Salt-facing keys use snake_case."""

from collections.abc import Mapping

from .errors import InvocationError


def options(data):
    if not isinstance(data, Mapping):
        raise InvocationError("INPUT_INVALID: expected a mapping")
    out = {}
    for key, value in data.items():
        if not isinstance(key, str) or not key:
            raise InvocationError("INPUT_INVALID: invalid option name")
        rac = key.replace("_", "-")
        if rac in out:
            raise InvocationError("INPUT_CONFLICT: repeated option after normalization")
        out[rac] = value
    return out


def public(value):
    if isinstance(value, list):
        return [public(item) for item in value]
    if isinstance(value, dict):
        return {key.replace("-", "_"): public(item) for key, item in value.items()}
    return value
