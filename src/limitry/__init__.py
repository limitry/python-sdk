from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

from .canonical import (
    CanonicalizationError,
    build_params_hash_preimage,
    canonicalize_params,
    compute_params_hash,
    redact_params,
)
from .client import (
    ActionDefinition,
    ApprovalsClient,
    CallerContext,
    LimitryApiError,
    LimitryClient,
    TenantPoliciesClient,
    create_limitry,
    define_action,
)
from .crypto import (
    VerifyApprovalTokenResult,
    VerifyPolicySnapshotResult,
    base64url_decode,
    base64url_encode,
    generate_ed25519_key_pair,
    hmac_sha256_hex,
    sign_approval_token,
    sign_policy_snapshot,
    verify_approval_token,
    verify_policy_snapshot,
)
from .fastapi import (
    GuardHttpRejection,
    build_default_deny_http_payload,
    build_default_require_approval_http_payload,
    limitry_guard,
)
from .fastmcp import wrap_mcp_tool
from .policy import (
    CallerType,
    CoreEvaluationResult,
    CounterCheckPlan,
    DecisionOutcome,
    FailMode,
    RiskTag,
    evaluate_policy,
)
from .webhooks import (
    VerifyWebhookSignatureResult,
    WebhookVerificationError,
    construct_webhook_event,
    sign_webhook_payload,
    verify_webhook_signature,
)

try:
    __version__ = _pkg_version("limitry")
except PackageNotFoundError:  # pragma: no cover - editable/uninstalled fallback
    __version__ = "1.0.0rc23"

__all__ = [
    "ActionDefinition",
    "ApprovalsClient",
    "CallerContext",
    "CallerType",
    "CanonicalizationError",
    "CoreEvaluationResult",
    "CounterCheckPlan",
    "DecisionOutcome",
    "FailMode",
    "GuardHttpRejection",
    "LimitryApiError",
    "LimitryClient",
    "RiskTag",
    "TenantPoliciesClient",
    "VerifyApprovalTokenResult",
    "VerifyPolicySnapshotResult",
    "VerifyWebhookSignatureResult",
    "WebhookVerificationError",
    "__version__",
    "base64url_decode",
    "base64url_encode",
    "build_default_deny_http_payload",
    "build_default_require_approval_http_payload",
    "build_params_hash_preimage",
    "canonicalize_params",
    "compute_params_hash",
    "construct_webhook_event",
    "create_limitry",
    "define_action",
    "evaluate_policy",
    "generate_ed25519_key_pair",
    "hmac_sha256_hex",
    "limitry_guard",
    "redact_params",
    "sign_approval_token",
    "sign_policy_snapshot",
    "sign_webhook_payload",
    "verify_approval_token",
    "verify_policy_snapshot",
    "verify_webhook_signature",
    "wrap_mcp_tool",
]
