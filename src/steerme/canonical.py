"""Canonical JSON and canonical UTC timestamps.

One implementation is shared by the configuration hash (``policy_version``) and the event hash, so
there is one answer to "what was hashed". Rules follow ``design/events.md`` §2:

- keys sorted, no insignificant whitespace, UTF-8;
- UTC timestamps as ``YYYY-MM-DDTHH:MM:SS.sssZ`` (millisecond precision, truncated at write time so
  a value read back from PostgreSQL canonicalises identically);
- ``null`` omitted from objects;
- numbers are integers only. A float cannot round-trip through ``jsonb`` and back to the same text
  deterministically, so a float in a hashed structure is an error, not a silent drift.

Anything that cannot be canonicalised raises `CanonicalError`; callers turn that into a named
refusal (``EVENT_INVALID`` / ``CONFIG_VALUE_INVALID``) rather than writing a hash that will not
verify later.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any


class CanonicalError(ValueError):
    """A value that has no deterministic canonical form."""


def canonical_timestamp(value: datetime) -> str:
    """Format an aware datetime as the canonical UTC form, truncated to milliseconds."""
    if value.tzinfo is None:
        raise CanonicalError("timestamp has no timezone; UTC is required")
    utc = value.astimezone(UTC)
    millis = utc.microsecond // 1000
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


def _canonicalise(value: Any, path: str) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        raise CanonicalError(
            f"{path}: floating point numbers have no canonical form; use an integer or a string"
        )
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key in sorted(value):
            if not isinstance(key, str):
                raise CanonicalError(f"{path}: object keys must be strings, got {type(key).__name__}")
            item = value[key]
            if item is None:
                continue  # null is omitted from objects
            out[key] = _canonicalise(item, f"{path}.{key}")
        return out
    if isinstance(value, (list, tuple)):
        return [_canonicalise(item, f"{path}[{index}]") for index, item in enumerate(value)]
    raise CanonicalError(f"{path}: {type(value).__name__} has no canonical form")


def canonical_json_bytes(value: Any) -> bytes:
    """Serialise a value to canonical JSON, as UTF-8 bytes."""
    normalised = _canonicalise(value, "$")
    text = json.dumps(
        normalised,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return text.encode("utf-8")
