"""Parse bounded RAC output without guessing field types or accepting partial blocks."""

import re
import uuid

from saltext.onec.utils.transport import SettingsError

_ALIASES = {
    "appid": "app-id",
    "sessionid": "session-id",
    "connid": "conn-id",
    "info-base": "infobase",
    "rmngraddress": "rmngr-address",
    "rmngrport": "rmngr-port",
    "rmngrpid": "rmngr-pid",
    "available-perfomance": "available-performance",
}
_KEY = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]*")


def canonical_id(value):
    """An object identity must never be the unassigned UUID."""
    uid = reference_id(value)
    if uid == "00000000-0000-0000-0000-000000000000":
        raise SettingsError("Expected nonzero UUID")
    return uid


def reference_id(value):
    """Runtime records may contain unassigned references such as lock owners."""
    try:
        if isinstance(value, str) and str(uuid.UUID(value)) == value.lower():
            return value.lower()
    except ValueError:
        pass
    raise SettingsError("Expected canonical UUID")


def _field(line):
    key, sep, value = line.partition(":")
    key = key.strip(" \t")
    if not sep or not _KEY.fullmatch(key):
        raise SettingsError("RAC_PARSE: invalid field or unexpected continuation")
    key = key.lower().replace("_", "-")
    value = value.strip(" \t")
    if value.startswith('"'):
        if len(value) < 2 or not value.endswith('"'):
            raise SettingsError("RAC_PARSE: incomplete quoted value")
        value = value[1:-1]
    if not value.isprintable():
        raise SettingsError("RAC_PARSE: control characters in value")
    return _ALIASES.get(key, key), value


def _blocks(text):
    row = {}
    for line in (
        text.removeprefix("\ufeff")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .split("\n")
    ):
        if not line.strip(" \t"):
            if row:
                yield row
                row = {}
            continue
        key, value = _field(line)
        if key in row:
            raise SettingsError("RAC_PARSE: duplicate field or alias")
        row[key] = value
    if row:
        yield row


def rows(text, key, *, layout="plain"):
    """plain list, versioned list with final trailer, single versioned detail or per-object versions."""
    if layout not in ("plain", "trailer", "detail", "objects"):
        raise SettingsError("RAC_PARSE: invalid layout")
    result = []
    seen = set()
    names = set()
    version = None
    for row in _blocks(text):
        if version is not None:
            raise SettingsError("RAC_PARSE: extra data after version")
        if "data-version" in row:
            if not re.fullmatch("[a-fA-F0-9]+", row["data-version"]):
                raise SettingsError("RAC_PARSE: invalid data-version")
            if len(row) == 1 and layout == "trailer":
                version = row["data-version"]
                continue
            if layout not in ("detail", "objects"):
                raise SettingsError("RAC_PARSE: unexpected data-version")
        if layout in ("detail", "objects") and "data-version" not in row:
            raise SettingsError("RAC_PARSE: missing object version")
        if key in ("name", "alias"):
            identity = row.get(key, "").casefold()
            if not identity or identity.strip() != identity or '"' in identity:
                raise SettingsError("RAC_PARSE: invalid name")
        else:
            try:
                identity = canonical_id(row.get(key))
            except ValueError:
                raise SettingsError("RAC_PARSE: invalid identifier") from None
            row[key] = identity
        if identity in seen:
            raise SettingsError("RAC_PARSE: duplicate identifier")
        seen.add(identity)
        if key in ("infobase", "cluster"):
            name = row.get("name")
            if not name or name.strip() != name:
                raise SettingsError("RAC_PARSE: missing or invalid name")
            if key == "infobase" and name.casefold() in names:
                raise SettingsError("RAC_PARSE: ambiguous infobase name")
            names.add(name.casefold())
        result.append(row)
    if layout == "trailer" and not version:
        raise SettingsError("RAC_PARSE: missing list version")
    if layout == "detail" and len(result) != 1:
        raise SettingsError("RAC_PARSE: expected one detail record")
    return result, version


def created_id(text, key):
    """Use only the named object identity; never infer a UUID from arbitrary output."""
    records = list(_blocks(text))
    if not records:
        return None
    if (
        len(records) != 1
        or key not in records[0]
        or set(records[0]) - {key, "data-version"}
    ):
        raise SettingsError("RAC_PARSE: invalid create acknowledgement")
    return canonical_id(records[0][key])
