from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when a parameter value cannot be deterministically canonicalized."""


def _normalize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(
                "Cannot canonicalize non-finite number (NaN or Infinity)."
            )
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _normalize_value(v) for k, v in value.items()}
    raise CanonicalizationError(f"Unsupported value type for canonicalization: {type(value).__name__}")


def canonicalize_params(value: Any) -> str:
    """Produce deterministic canonical JSON matching @limitry/sdk/core."""
    normalized = _normalize_value(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def build_params_hash_preimage(action: str, params: dict[str, Any] | None = None) -> str:
    return f"params:v1:{canonicalize_params({'action': action, 'params': params or {}})}"


def compute_params_hash(action: str, params: dict[str, Any] | None = None) -> str:
    preimage = build_params_hash_preimage(action, params)
    digest = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


_FORBIDDEN_SEGMENTS = frozenset({"__proto__", "constructor", "prototype"})


def _clone_plain(value: Any) -> Any:
    if isinstance(value, list):
        return [_clone_plain(item) for item in value]
    if isinstance(value, dict):
        return {k: _clone_plain(v) for k, v in value.items()}
    return value


def redact_params(
    params: dict[str, Any], redact_paths: list[str] | tuple[str, ...] | None = None
) -> dict[str, Any]:
    cloned: dict[str, Any] = _clone_plain(params)
    if not redact_paths:
        return cloned
    for path in redact_paths:
        segments = [s for s in path.split(".") if s]
        if not segments or any(s in _FORBIDDEN_SEGMENTS for s in segments):
            continue
        cursor: Any = cloned
        for seg in segments[:-1]:
            if not isinstance(cursor, dict) or seg not in cursor:
                cursor = None
                break
            cursor = cursor[seg]
        if isinstance(cursor, dict) and segments[-1] in cursor:
            cursor[segments[-1]] = "[REDACTED]"
    return cloned
