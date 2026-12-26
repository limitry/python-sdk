from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from .client import ActionDefinition, CallerContext, LimitryClient
from .policy import FailMode


@dataclass(frozen=True)
class GuardHttpRejection(Exception):
    """Raised or converted into a FastAPI/Starlette JSONResponse with zero Limitry branding."""

    status_code: int
    body: dict[str, Any]
    headers: dict[str, str]
    decision: dict[str, Any]


def build_default_deny_http_payload(decision: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
    if decision.get("reasonCode") == "rate_limit_exceeded":
        retry_after = (decision.get("counter") or {}).get("retryAfterSeconds")
        headers: dict[str, str] = {}
        error_body: dict[str, Any] = {
            "code": "rate_limit_exceeded",
            "message": decision["message"],
        }
        if retry_after is not None:
            headers["Retry-After"] = str(retry_after)
            error_body["retry_after_seconds"] = retry_after
        return 429, {"error": error_body}, headers

    return (
        403,
        {
            "error": {
                "code": "action_denied",
                "reason": decision["reasonCode"],
                "message": decision["message"],
            }
        },
        {},
    )


def build_default_require_approval_http_payload(
    decision: dict[str, Any],
) -> tuple[int, dict[str, Any], dict[str, str]]:
    approval = decision["approval"]
    return (
        403,
        {
            "error": {
                "code": "approval_required",
                "message": decision["message"],
                "approval_id": approval["id"],
                "expires_at": approval["expiresAt"],
                "retry_header": "X-Approval-Token",
            }
        },
        {},
    )


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def limitry_guard(
    *,
    client: LimitryClient,
    action: str | ActionDefinition,
    get_tenant_id: Callable[[Any], str | Awaitable[str]],
    get_caller: Callable[[Any], CallerContext | dict[str, Any] | Awaitable[CallerContext | dict[str, Any]]],
    get_params: Callable[[Any], dict[str, Any] | Awaitable[dict[str, Any]]] | None = None,
    skip: Callable[[Any], bool | Awaitable[bool]] | None = None,
    get_approval_token: Callable[[Any], str | None] | None = None,
    get_idempotency_key: Callable[[Any], str | None] | None = None,
    get_resource_scope: Callable[[Any], str | None] | None = None,
    get_summary: Callable[[Any, dict[str, Any]], str] | None = None,
    fail_mode: FailMode | None = None,
    on_deny: Callable[[Any, dict[str, Any]], Any] | None = None,
    on_require_approval: Callable[[Any, dict[str, Any]], Any] | None = None,
) -> Callable[[Any], Awaitable[dict[str, Any] | None]]:
    """FastAPI/Starlette dependency enforcing Limitry guardrails transparently.

    On `allow`, attaches `decision` to `request.state.guard_decision` (if `request.state` exists)
    and returns `decision`. On `deny` or `require_approval`, raises FastAPI's `HTTPException`
    (if FastAPI is installed) or `GuardHttpRejection` with completely unbranded JSON.

    Custom `on_deny` and `on_require_approval` callbacks MUST raise an exception (such as
    `fastapi.HTTPException` or `GuardHttpRejection`) to abort request execution. In FastAPI
    `dependencies=[Depends(...)]`, returning a value does not block the route handler, so
    `limitry_guard` raises `RuntimeError` if either callback returns without raising.
    """

    async def dependency(request: Any) -> dict[str, Any] | None:
        if skip is not None and await _maybe_await(skip(request)):
            return None

        tenant_id = await _maybe_await(get_tenant_id(request))
        caller = await _maybe_await(get_caller(request))
        if get_params is not None:
            params = await _maybe_await(get_params(request))
        elif hasattr(request, "json"):
            try:
                parsed = await request.json()
                params = parsed if isinstance(parsed, dict) else {}
            except (ValueError, RuntimeError):
                params = {}
        else:
            params = {}

        headers = getattr(request, "headers", {}) or {}
        approval_token = (
            get_approval_token(request)
            if get_approval_token is not None
            else headers.get("x-approval-token")
        )
        idempotency_key = (
            get_idempotency_key(request)
            if get_idempotency_key is not None
            else headers.get("idempotency-key")
        )
        resource_scope = get_resource_scope(request) if get_resource_scope is not None else None
        summary = get_summary(request, params) if get_summary is not None else None

        decision = await client.evaluate(
            action=action,
            tenant_id=tenant_id,
            caller=caller,
            params=params,
            approval_token=approval_token,
            idempotency_key=idempotency_key,
            resource_scope=resource_scope,
            summary=summary,
            fail_mode=fail_mode,
        )

        state = getattr(request, "state", None)
        if state is not None:
            state.guard_decision = decision

        if decision["decision"] == "allow":
            return decision

        if decision["decision"] == "require_approval":
            if on_require_approval is not None:
                await _maybe_await(on_require_approval(request, decision))
                raise RuntimeError(
                    "limitry_guard on_require_approval callback returned without raising an "
                    "exception. In FastAPI dependencies, returning a value does not block the "
                    "route handler; raise fastapi.HTTPException (or GuardHttpRejection) instead."
                )
            status_code, body, resp_headers = build_default_require_approval_http_payload(decision)
        else:
            if on_deny is not None:
                await _maybe_await(on_deny(request, decision))
                raise RuntimeError(
                    "limitry_guard on_deny callback returned without raising an exception. "
                    "In FastAPI dependencies, returning a value does not block the route "
                    "handler; raise fastapi.HTTPException (or GuardHttpRejection) instead."
                )
            status_code, body, resp_headers = build_default_deny_http_payload(decision)

        try:
            from fastapi import HTTPException  # type: ignore[import-not-found]

            raise HTTPException(status_code=status_code, detail=body["error"], headers=resp_headers)
        except ImportError:
            raise GuardHttpRejection(
                status_code=status_code,
                body=body,
                headers=resp_headers,
                decision=decision,
            ) from None

    return dependency
