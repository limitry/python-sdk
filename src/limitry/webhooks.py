from __future__ import annotations

import hmac
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .crypto import hmac_sha256_hex

_VALID_EVENT_TYPES = frozenset({"approval.requested", "approval.resolved", "policy.updated"})


class WebhookVerificationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class VerifyWebhookSignatureResult:
    valid: bool
    timestamp: int | None = None
    code: str | None = None
    message: str | None = None


def _decode_raw_body(raw_body: str | bytes) -> str:
    return raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body


def _get_header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def sign_webhook_payload(raw_body: str | bytes, timestamp: int, secret: str) -> str:
    body = _decode_raw_body(raw_body)
    return f"v1={hmac_sha256_hex(secret, f'{timestamp}.{body}')}"


def verify_webhook_signature(
    *,
    raw_body: str | bytes,
    headers: Mapping[str, str],
    secret: str | Sequence[str],
    tolerance_seconds: int = 300,
    now_seconds: int | None = None,
) -> VerifyWebhookSignatureResult:
    sig_header = _get_header(headers, "x-limitry-signature")
    ts_header = _get_header(headers, "x-limitry-timestamp")
    if not sig_header or not ts_header:
        return VerifyWebhookSignatureResult(
            valid=False,
            code="missing_headers",
            message="Missing required webhook signature or timestamp headers.",
        )

    ts_clean = ts_header.strip()
    if not ts_clean.isdigit():
        return VerifyWebhookSignatureResult(
            valid=False,
            code="invalid_timestamp",
            message="Webhook timestamp header must be a Unix epoch integer.",
        )

    timestamp = int(ts_clean)
    now = int(time.time()) if now_seconds is None else int(now_seconds)
    if abs(now - timestamp) > tolerance_seconds:
        return VerifyWebhookSignatureResult(
            valid=False,
            code="timestamp_out_of_tolerance",
            message="Webhook timestamp is outside the allowed replay tolerance window.",
        )

    candidates = [
        part[3:]
        for part in re.split(r"[\s,]+", sig_header.strip())
        if part.startswith("v1=")
    ]
    if not candidates:
        return VerifyWebhookSignatureResult(
            valid=False,
            code="invalid_signature",
            message="No v1 webhook signature present.",
        )

    secrets = [secret] if isinstance(secret, str) else list(secret)
    signed_payload = f"{timestamp}.{_decode_raw_body(raw_body)}"
    for sec in secrets:
        expected = hmac_sha256_hex(sec, signed_payload)
        for cand in candidates:
            if hmac.compare_digest(expected, cand):
                return VerifyWebhookSignatureResult(valid=True, timestamp=timestamp)

    return VerifyWebhookSignatureResult(
        valid=False,
        code="invalid_signature",
        message="Webhook signature verification failed.",
    )


def construct_webhook_event(
    *,
    raw_body: str | bytes,
    headers: Mapping[str, str],
    secret: str | Sequence[str],
    tolerance_seconds: int = 300,
    now_seconds: int | None = None,
) -> dict[str, Any]:
    res = verify_webhook_signature(
        raw_body=raw_body,
        headers=headers,
        secret=secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not res.valid:
        raise WebhookVerificationError(res.code or "invalid_signature", res.message or "Invalid signature")

    try:
        parsed = json.loads(_decode_raw_body(raw_body))
    except json.JSONDecodeError as exc:
        raise WebhookVerificationError("invalid_payload", "Webhook body is not valid JSON.") from exc

    if (
        not isinstance(parsed, dict)
        or not isinstance(parsed.get("id"), str)
        or parsed.get("apiVersion") != "2026-01"
        or parsed.get("type") not in _VALID_EVENT_TYPES
        or not isinstance(parsed.get("createdAt"), str)
        or not isinstance(parsed.get("projectId"), str)
        or not isinstance(parsed.get("tenantId"), str)
        or not isinstance(parsed.get("data"), dict)
    ):
        raise WebhookVerificationError(
            "invalid_payload", "Webhook payload is missing required event envelope fields."
        )

    return parsed
