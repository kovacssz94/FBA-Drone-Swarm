from __future__ import annotations

import base64
import dataclasses
import json
import math
from collections.abc import Mapping
from enum import Enum
from typing import Any


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def to_primitive(value: Any) -> Any:
    """Convert protocol objects into a deterministic JSON-compatible tree.

    Bytes are explicitly typed instead of being silently decoded. Protocol data
    should use integer units (for example millimetres and microseconds); finite
    floats are supported only for metadata and test input.
    """
    if dataclasses.is_dataclass(value):
        return to_primitive({field.name: getattr(value, field.name) for field in dataclasses.fields(value)})
    if isinstance(value, bytes):
        return {"$b64": _b64url(value)}
    if isinstance(value, Enum):
        return to_primitive(value.value)
    if isinstance(value, Mapping):
        return {str(k): to_primitive(v) for k, v in sorted(value.items(), key=lambda x: str(x[0]))}
    if isinstance(value, (list, tuple)):
        return [to_primitive(v) for v in value]
    if isinstance(value, (set, frozenset)):
        converted = [to_primitive(v) for v in value]
        return sorted(converted, key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":")))
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Non-finite floats are forbidden in protocol messages")
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported protocol value: {type(value)!r}")


def canonical_json(value: Any) -> bytes:
    """Return the exact byte representation signed and measured by the prototype."""
    return json.dumps(
        to_primitive(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def parse_canonical_json(data: bytes) -> Any:
    return json.loads(data.decode("ascii"))


def typed_bytes(value: Any) -> bytes:
    if not isinstance(value, dict) or set(value) != {"$b64"}:
        raise ValueError("Expected a typed byte string")
    return b64url_decode(value["$b64"])
