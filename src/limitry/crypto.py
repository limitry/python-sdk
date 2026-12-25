from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .canonical import compute_params_hash

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
DEFAULT_APPROVAL_TTL_SECONDS = 300
MIN_APPROVAL_TTL_SECONDS = 60
MAX_APPROVAL_TTL_SECONDS = 600
DEFAULT_CLOCK_SKEW_SECONDS = 5

ApprovalTokenFailureCode = Literal[
    "malformed",
    "unknown_kid",
    "invalid_signature",
    "expired",
    "issuer_mismatch",
    "audience_mismatch",
    "tenant_mismatch",
    "action_mismatch",
    "caller_mismatch",
    "params_mismatch",
]


@dataclass(frozen=True)
class VerifyApprovalTokenResult:
    valid: bool
    claims: dict[str, Any] | None = None
    kid: str | None = None
    code: ApprovalTokenFailureCode | None = None
    message: str | None = None


@dataclass(frozen=True)
class VerifyPolicySnapshotResult:
    valid: bool
    claims: dict[str, Any] | None = None
    kid: str | None = None
    code: str | None = None
    message: str | None = None


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(encoded: str) -> bytes:
    """Decode base64url strictly, rejecting non-canonical trailing padding bits."""
    if not _B64URL_RE.match(encoded) or len(encoded) % 4 == 1:
        raise ValueError("Invalid base64url string")
    padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    if base64url_encode(decoded) != encoded:
        raise ValueError("Non-canonical base64url encoding")
    return decoded


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_ed25519_key_pair(kid: str) -> tuple[dict[str, str], dict[str, str]]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    raw_pub = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    raw_priv = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": base64url_encode(raw_pub),
    }
    private_jwk = {**public_jwk, "d": base64url_encode(raw_priv)}
    return public_jwk, private_jwk


def _sign_compact_jws(
    header: dict[str, Any], payload: dict[str, Any], private_jwk: dict[str, str]
) -> str:
    enc_header = base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    enc_payload = base64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{enc_header}.{enc_payload}"
    priv = Ed25519PrivateKey.from_private_bytes(base64url_decode(private_jwk["d"]))
    sig = priv.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{base64url_encode(sig)}"


def _parse_compact_jws(token: str) -> tuple[dict[str, Any], dict[str, Any], str, bytes] | None:
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        return None
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(base64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(base64url_decode(payload_b64).decode("utf-8"))
        sig = base64url_decode(sig_b64)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, f"{header_b64}.{payload_b64}", sig


def sign_approval_token(
    private_jwk: dict[str, str],
    *,
    iss: str,
    aud: str,
    jti: str,
    approval_id: str,
    tenant_id: str,
    action: str,
    params_hash: str,
    approver_ref: str,
    caller_id: str | None = None,
    iat: int | None = None,
    exp: int | None = None,
    ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
) -> str:
    now_iat = int(time.time()) if iat is None else int(iat)
    ttl = (int(exp) - now_iat) if exp is not None else int(ttl_seconds)
    if ttl < MIN_APPROVAL_TTL_SECONDS or ttl > MAX_APPROVAL_TTL_SECONDS:
        raise ValueError(
            f"Approval token TTL must be between {MIN_APPROVAL_TTL_SECONDS} and {MAX_APPROVAL_TTL_SECONDS} seconds"
        )
    header = {
        "alg": "EdDSA",
        "typ": "approval+jwt",
        "kid": private_jwk["kid"],
    }
    claims: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "jti": jti,
        "approval_id": approval_id,
        "tenant_id": tenant_id,
        "action": action,
        "params_hash": params_hash,
        "approver_ref": approver_ref,
        "iat": now_iat,
        "exp": now_iat + ttl,
    }
    if caller_id is not None:
        claims["caller_id"] = caller_id
    return _sign_compact_jws(header, claims, private_jwk)


def _is_valid_claims_shape(payload: dict[str, Any]) -> bool:
    str_fields = ("iss", "aud", "jti", "approval_id", "tenant_id", "action", "params_hash", "approver_ref")
    if any(not isinstance(payload.get(k), str) or not payload[k] for k in str_fields):
        return False
    if not str(payload["params_hash"]).startswith("sha256:"):
        return False
    if not isinstance(payload.get("iat"), (int, float)) or isinstance(payload.get("iat"), bool):
        return False
    if not isinstance(payload.get("exp"), (int, float)) or isinstance(payload.get("exp"), bool):
        return False
    return not (
        "caller_id" in payload
        and payload["caller_id"] is not None
        and not isinstance(payload["caller_id"], str)
    )


def verify_approval_token(
    *,
    token: str,
    jwks: dict[str, Any],
    expected_tenant_id: str,
    expected_action: str,
    params: dict[str, Any] | None = None,
    expected_project_id: str | None = None,
    expected_issuer: str | None = None,
    expected_caller_id: str | None = None,
    now_seconds: int | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    max_ttl_seconds: int = MAX_APPROVAL_TTL_SECONDS,
) -> VerifyApprovalTokenResult:
    """Verify an Ed25519 approval token offline against JWKS and canonical params_hash.

    If the token carries a `caller_id` claim, `expected_caller_id` MUST be supplied and match.
    """
    parsed = _parse_compact_jws(token)
    if parsed is None:
        return VerifyApprovalTokenResult(
            valid=False, code="malformed", message="Approval token is malformed."
        )
    header, payload, signing_input, sig = parsed
    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or header.get("typ") != "approval+jwt" or not isinstance(kid, str) or not kid:
        return VerifyApprovalTokenResult(
            valid=False, code="malformed", message="Approval token header is invalid."
        )

    keys = jwks.get("keys") or []
    jwk = next(
        (
            k
            for k in keys
            if k.get("kid") == kid
            and k.get("kty") == "OKP"
            and k.get("crv") == "Ed25519"
            and k.get("alg") == "EdDSA"
        ),
        None,
    )
    if jwk is None:
        return VerifyApprovalTokenResult(
            valid=False,
            code="unknown_kid",
            message="Approval token signing key is unknown.",
            kid=kid,
        )

    try:
        pub = Ed25519PublicKey.from_public_bytes(base64url_decode(jwk["x"]))
        pub.verify(sig, signing_input.encode("ascii"))
    except (InvalidSignature, ValueError):
        return VerifyApprovalTokenResult(
            valid=False,
            code="invalid_signature",
            message="Approval token signature is invalid.",
            kid=kid,
        )

    if not _is_valid_claims_shape(payload):
        return VerifyApprovalTokenResult(
            valid=False,
            code="malformed",
            message="Approval token claims are incomplete.",
            kid=kid,
        )

    now = int(time.time()) if now_seconds is None else int(now_seconds)
    iat = int(payload["iat"])
    exp = int(payload["exp"])

    if exp <= iat or (exp - iat) > max_ttl_seconds:
        return VerifyApprovalTokenResult(
            valid=False,
            code="malformed",
            message="Approval token lifetime is outside allowed bounds.",
            kid=kid,
        )
    if now - clock_skew_seconds >= exp:
        return VerifyApprovalTokenResult(
            valid=False, code="expired", message="Approval token has expired.", kid=kid
        )
    if iat > now + clock_skew_seconds:
        return VerifyApprovalTokenResult(
            valid=False,
            code="malformed",
            message="Approval token issued-at timestamp is in the future.",
            kid=kid,
        )
    if expected_issuer is not None and payload["iss"] != expected_issuer:
        return VerifyApprovalTokenResult(
            valid=False,
            code="issuer_mismatch",
            message="Approval token issuer does not match.",
            kid=kid,
        )
    if expected_project_id is not None and payload["aud"] != expected_project_id:
        return VerifyApprovalTokenResult(
            valid=False,
            code="audience_mismatch",
            message="Approval token audience does not match.",
            kid=kid,
        )
    if payload["tenant_id"] != expected_tenant_id:
        return VerifyApprovalTokenResult(
            valid=False,
            code="tenant_mismatch",
            message="Approval token tenant does not match.",
            kid=kid,
        )
    if payload["action"] != expected_action:
        return VerifyApprovalTokenResult(
            valid=False,
            code="action_mismatch",
            message="Approval token action does not match.",
            kid=kid,
        )
    bound_caller = payload.get("caller_id")
    if bound_caller is not None and (expected_caller_id is None or bound_caller != expected_caller_id):
        return VerifyApprovalTokenResult(
            valid=False,
            code="caller_mismatch",
            message="Approval token caller does not match.",
            kid=kid,
        )

    expected_hash = compute_params_hash(expected_action, params)
    if not hmac.compare_digest(str(payload["params_hash"]), expected_hash):
        return VerifyApprovalTokenResult(
            valid=False,
            code="params_mismatch",
            message="Approval token parameters do not match the requested action.",
            kid=kid,
        )

    return VerifyApprovalTokenResult(valid=True, claims=payload, kid=kid)


def sign_policy_snapshot(
    private_jwk: dict[str, str],
    *,
    iss: str,
    aud: str,
    policy: dict[str, Any],
    iat: int | None = None,
    exp: int | None = None,
    ttl_seconds: int = 3600,
) -> str:
    now_iat = int(time.time()) if iat is None else int(iat)
    final_exp = (now_iat + ttl_seconds) if exp is None else int(exp)
    header = {
        "alg": "EdDSA",
        "typ": "policy-snapshot+jwt",
        "kid": private_jwk["kid"],
    }
    payload = {
        "iss": iss,
        "aud": aud,
        "iat": now_iat,
        "exp": final_exp,
        "policy": policy,
    }
    return _sign_compact_jws(header, payload, private_jwk)


def verify_policy_snapshot(
    *,
    token: str,
    jwks: dict[str, Any],
    expected_issuer: str | None = None,
    expected_project_id: str | None = None,
    now_seconds: int | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> VerifyPolicySnapshotResult:
    parsed = _parse_compact_jws(token)
    if parsed is None:
        return VerifyPolicySnapshotResult(
            valid=False, code="malformed", message="Policy snapshot token is malformed."
        )
    header, payload, signing_input, sig = parsed
    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or header.get("typ") != "policy-snapshot+jwt" or not isinstance(kid, str) or not kid:
        return VerifyPolicySnapshotResult(
            valid=False, code="malformed", message="Policy snapshot header is invalid."
        )

    keys = jwks.get("keys") or []
    jwk = next(
        (
            k
            for k in keys
            if k.get("kid") == kid
            and k.get("kty") == "OKP"
            and k.get("crv") == "Ed25519"
            and k.get("alg") == "EdDSA"
        ),
        None,
    )
    if jwk is None:
        return VerifyPolicySnapshotResult(
            valid=False,
            code="unknown_kid",
            message="Policy snapshot signing key is unknown.",
            kid=kid,
        )

    try:
        pub = Ed25519PublicKey.from_public_bytes(base64url_decode(jwk["x"]))
        pub.verify(sig, signing_input.encode("ascii"))
    except (InvalidSignature, ValueError):
        return VerifyPolicySnapshotResult(
            valid=False,
            code="invalid_signature",
            message="Policy snapshot signature is invalid.",
            kid=kid,
        )

    policy = payload.get("policy")
    if not isinstance(policy, dict) or policy.get("schemaVersion") != 1:
        return VerifyPolicySnapshotResult(
            valid=False, code="malformed", message="Policy snapshot payload is invalid.", kid=kid
        )

    now = int(time.time()) if now_seconds is None else int(now_seconds)
    if now - clock_skew_seconds >= int(payload.get("exp", 0)):
        return VerifyPolicySnapshotResult(
            valid=False, code="expired", message="Policy snapshot has expired.", kid=kid
        )
    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        return VerifyPolicySnapshotResult(
            valid=False, code="issuer_mismatch", message="Policy snapshot issuer does not match.", kid=kid
        )
    if expected_project_id is not None and payload.get("aud") != expected_project_id:
        return VerifyPolicySnapshotResult(
            valid=False, code="audience_mismatch", message="Policy snapshot audience does not match.", kid=kid
        )

    return VerifyPolicySnapshotResult(valid=True, claims=payload, kid=kid)
