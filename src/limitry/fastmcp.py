from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import Any

from .client import ActionDefinition, CallerContext, LimitryClient
from .policy import FailMode


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _default_format_require_approval(
    decision: dict[str, Any], approval_token_arg: str
) -> dict[str, Any]:
    approval = decision["approval"]
    return {
        "isError": True,
        "content": [
            {
                "type": "text",
                "text": (
                    f"Approval required before executing this action. Reference ID: {approval['id']} "
                    f"(expires {approval['expiresAt']}). Ask the user to approve this request, "
                    f"then retry with the provided {approval_token_arg}."
                ),
            }
        ],
        "structuredContent": {
            "status": "approval_required",
            "approvalId": approval["id"],
            "expiresAt": approval["expiresAt"],
            "retryParameter": approval_token_arg,
        },
    }


def _default_format_deny(decision: dict[str, Any]) -> dict[str, Any]:
    structured: dict[str, Any] = {
        "status": "denied",
        "reason": decision["reasonCode"],
    }
    retry_after = (decision.get("counter") or {}).get("retryAfterSeconds")
    if retry_after is not None:
        structured["retryAfterSeconds"] = retry_after
    return {
        "isError": True,
        "content": [{"type": "text", "text": decision["message"]}],
        "structuredContent": structured,
    }


def wrap_mcp_tool(
    *,
    client: LimitryClient,
    action: str | ActionDefinition,
    get_tenant_id: Callable[[dict[str, Any]], str | Awaitable[str]],
    get_caller: Callable[[dict[str, Any]], CallerContext | dict[str, Any] | Awaitable[CallerContext | dict[str, Any]]],
    approval_token_arg: str = "approvalToken",
    idempotency_key_arg: str = "idempotencyKey",
    get_resource_scope: Callable[[dict[str, Any]], str | None] | None = None,
    get_summary: Callable[[dict[str, Any]], str] | None = None,
    fail_mode: FailMode | None = None,
    format_deny: Callable[[dict[str, Any]], Any] | None = None,
    format_require_approval: Callable[[dict[str, Any]], Any] | None = None,
) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
    """Decorator/wrapper for FastMCP and Python MCP tool handlers.

    Extracts and strips `approvalToken` (and `idempotencyKey`) from tool kwargs BEFORE
    computing `params_hash` and BEFORE calling the wrapped tool handler.
    """

    def decorator(handler: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        @wraps(handler)
        async def wrapped(**kwargs: Any) -> Any:
            clean_args: dict[str, Any] = {}
            approval_token: str | None = None
            idempotency_key: str | None = None

            for key, value in kwargs.items():
                if key == approval_token_arg:
                    if isinstance(value, str) and value:
                        approval_token = value
                    continue
                if key == idempotency_key_arg:
                    if isinstance(value, str) and value:
                        idempotency_key = value
                    continue
                clean_args[key] = value

            tenant_id = await _maybe_await(get_tenant_id(clean_args))
            caller = await _maybe_await(get_caller(clean_args))
            resource_scope = get_resource_scope(clean_args) if get_resource_scope else None
            summary = get_summary(clean_args) if get_summary else None

            decision = await client.evaluate(
                action=action,
                tenant_id=tenant_id,
                caller=caller,
                params=clean_args,
                approval_token=approval_token,
                idempotency_key=idempotency_key,
                resource_scope=resource_scope,
                summary=summary,
                fail_mode=fail_mode,
            )

            if decision["decision"] == "allow":
                return await handler(**clean_args)

            if decision["decision"] == "require_approval":
                if format_require_approval is not None:
                    return format_require_approval(decision)
                return _default_format_require_approval(decision, approval_token_arg)

            if format_deny is not None:
                return format_deny(decision)
            return _default_format_deny(decision)

        return wrapped

    return decorator
