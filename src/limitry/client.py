from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Self
from urllib.parse import quote

import httpx

from .canonical import compute_params_hash, redact_params
from .crypto import verify_approval_token, verify_policy_snapshot
from .policy import (
    CallerType,
    CoreEvaluationResult,
    CounterCheckPlan,
    DecisionOutcome,
    FailMode,
    RiskTag,
    evaluate_policy,
)


class LimitryApiError(RuntimeError):
    def __init__(self, status: int, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class CallerContext:
    id: str
    type: CallerType
    name: str | None = None
    scopes: list[str] | None = None
    metadata: dict[str, str | int | float | bool] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "type": self.type}
        if self.name is not None:
            out["name"] = self.name
        if self.scopes is not None:
            out["scopes"] = list(self.scopes)
        if self.metadata is not None:
            out["metadata"] = dict(self.metadata)
        return out


@dataclass(frozen=True)
class ActionDefinition:
    action: str
    risk_tags: list[RiskTag] = field(default_factory=list)
    fail_mode: FailMode = "closed"
    redact_paths: list[str] | None = None
    summary: Callable[[dict[str, Any]], str] | None = None


def define_action(
    action: str,
    *,
    risk_tags: list[RiskTag] | None = None,
    fail_mode: FailMode = "closed",
    redact_paths: list[str] | None = None,
    summary: Callable[[dict[str, Any]], str] | None = None,
) -> ActionDefinition:
    return ActionDefinition(
        action=action,
        risk_tags=list(risk_tags or []),
        fail_mode=fail_mode,
        redact_paths=list(redact_paths) if redact_paths else None,
        summary=summary,
    )


@dataclass
class _CachedSnapshot:
    policy: dict[str, Any] | None
    fetched_at_ms: float
    etag: str | None = None


class ApprovalsClient:
    def __init__(self, client: LimitryClient) -> None:
        self._client = client

    async def list(
        self,
        *,
        tenant_id: str,
        status: str | None = None,
        action: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, str] = {"tenantId": tenant_id}
        if status:
            params["status"] = status
        if action:
            params["action"] = action
        if limit is not None:
            params["limit"] = str(limit)
        if cursor:
            params["cursor"] = cursor
        data, _ = await self._client._request_json("GET", "/v1/approvals", params=params)
        return data or {"items": []}

    async def get(self, approval_id: str, *, tenant_id: str) -> dict[str, Any]:
        data, _ = await self._client._request_json(
            "GET",
            f"/v1/approvals/{quote(approval_id, safe='')}",
            params={"tenantId": tenant_id},
        )
        if not data or "approval" not in data:
            raise RuntimeError("Approval record missing from response")
        return data["approval"]

    async def approve(
        self,
        approval_id: str,
        *,
        tenant_id: str,
        approver_ref: str,
        note: str | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"tenantId": tenant_id, "approverRef": approver_ref}
        if note is not None:
            body["note"] = note
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        data, _ = await self._client._request_json(
            "POST", f"/v1/approvals/{quote(approval_id, safe='')}/approve", json_body=body
        )
        if not data or "approvalToken" not in data:
            raise RuntimeError("Approval token missing from approve response")
        return data

    async def deny(
        self,
        approval_id: str,
        *,
        tenant_id: str,
        approver_ref: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"tenantId": tenant_id, "approverRef": approver_ref}
        if reason is not None:
            body["reason"] = reason
        data, _ = await self._client._request_json(
            "POST", f"/v1/approvals/{quote(approval_id, safe='')}/deny", json_body=body
        )
        if not data or "approval" not in data:
            raise RuntimeError("Approval record missing from deny response")
        return data


class TenantPoliciesClient:
    def __init__(self, client: LimitryClient) -> None:
        self._client = client

    async def get(self, tenant_id: str) -> dict[str, Any]:
        data, _ = await self._client._request_json(
            "GET", f"/v1/tenants/{quote(tenant_id, safe='')}/policy"
        )
        if not data or "effectivePolicy" not in data:
            raise RuntimeError("Tenant policy missing from response")
        return data

    async def upsert(
        self,
        tenant_id: str,
        *,
        rules: list[dict[str, Any]],
        default_effect: DecisionOutcome = "allow",
        expected_version: int | None = None,
        updated_by: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"rules": rules, "defaultEffect": default_effect}
        if expected_version is not None:
            body["expectedVersion"] = expected_version
        if updated_by is not None:
            body["updatedBy"] = updated_by
        data, _ = await self._client._request_json(
            "PUT", f"/v1/tenants/{quote(tenant_id, safe='')}/policy", json_body=body
        )
        if not data or "policy" not in data:
            raise RuntimeError("Upserted tenant policy missing from response")
        self._client._set_tenant_cache(tenant_id, _CachedSnapshot(policy=data["policy"], fetched_at_ms=time.time() * 1000))
        return data

    async def reset(self, tenant_id: str) -> dict[str, Any]:
        data, _ = await self._client._request_json(
            "DELETE", f"/v1/tenants/{quote(tenant_id, safe='')}/policy"
        )
        self._client._set_tenant_cache(tenant_id, _CachedSnapshot(policy=None, fetched_at_ms=time.time() * 1000))
        return data or {"reset": True}

    async def simulate(
        self,
        tenant_id: str,
        *,
        action: str,
        caller: CallerContext | dict[str, Any],
        risk_tags: list[RiskTag] | None = None,
        params: dict[str, Any] | None = None,
        environment: str | None = None,
        candidate_rules: list[dict[str, Any]] | None = None,
    ) -> CoreEvaluationResult:
        project_policy, tenant_policy, _ = await self._client._resolve_policies(tenant_id)
        effective_tenant = tenant_policy
        if candidate_rules is not None:
            effective_tenant = {
                "schemaVersion": 1,
                "projectId": project_policy["projectId"],
                "tenantId": tenant_id,
                "version": (tenant_policy["version"] if tenant_policy else 0) + 1,
                "defaultEffect": (tenant_policy or project_policy).get("defaultEffect", "allow"),
                "rules": candidate_rules,
                "issuedAt": "",
            }
        caller_dict = caller.to_dict() if isinstance(caller, CallerContext) else caller
        return evaluate_policy(
            {
                "action": {"key": action, "riskTags": list(risk_tags or [])},
                "tenantId": tenant_id,
                "params": params or {},
                "caller": caller_dict,
                "context": {"environment": environment or self._client.environment},
            },
            project_policy,
            effective_tenant,
        )


class LimitryClient:
    """Async local-first Limitry guardrail client with full parity to @limitry/sdk."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.limitry.com",
        environment: str = "production",
        expected_issuer: str | None = None,
        expected_project_id: str | None = None,
        refresh_interval_ms: int = 30_000,
        max_stale_ms: int = 300_000,
        max_tenants: int = 1_000,
        timeout_seconds: float = 3.0,
        nonce_store: Callable[[str, int], Awaitable[bool]] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        on_transport_error: Callable[[Exception, dict[str, Any]], None] | None = None,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self.environment = environment
        self._expected_issuer = expected_issuer
        self._expected_project_id = expected_project_id
        self._refresh_interval_ms = refresh_interval_ms
        self._max_stale_ms = max_stale_ms
        self._max_tenants = max_tenants
        self._nonce_store = nonce_store
        self._on_transport_error = on_transport_error

        self._http = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=timeout_seconds,
            transport=transport,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
        )

        self._jwks_cache: tuple[dict[str, Any], float] | None = None
        self._project_cache: _CachedSnapshot | None = None
        self._tenant_cache: OrderedDict[str, _CachedSnapshot] = OrderedDict()
        self._background_tasks: set[asyncio.Task[Any]] = set()

        self.approvals = ApprovalsClient(self)
        self.tenant_policies = TenantPoliciesClient(self)

    async def close(self) -> None:
        for task in list(self._background_tasks):
            task.cancel()
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    def _set_tenant_cache(self, tenant_id: str, entry: _CachedSnapshot) -> None:
        if tenant_id in self._tenant_cache:
            self._tenant_cache.move_to_end(tenant_id)
        self._tenant_cache[tenant_id] = entry
        while len(self._tenant_cache) > self._max_tenants:
            self._tenant_cache.popitem(last=False)

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_not_modified: bool = False,
    ) -> tuple[dict[str, Any] | None, str | None]:
        res = await self._http.request(
            method, path, params=params, json=json_body, headers=headers
        )
        etag = res.headers.get("etag")
        if allow_not_modified and res.status_code == 304:
            return None, etag
        if res.status_code >= 400:
            msg = f"Control plane returned HTTP {res.status_code}"
            code: str | None = None
            try:
                err_json = res.json()
                if isinstance(err_json, dict) and isinstance(err_json.get("error"), dict):
                    msg = str(err_json["error"].get("message", msg))
                    code = err_json["error"].get("code")
            except ValueError:
                pass
            raise LimitryApiError(res.status_code, msg, code)
        if res.status_code == 204 or not res.content:
            return None, etag
        return res.json(), etag

    async def _get_jwks(self, force_refresh: bool = False) -> dict[str, Any]:
        now_ms = time.time() * 1000
        if not force_refresh and self._jwks_cache and (now_ms - self._jwks_cache[1]) <= self._max_stale_ms:
            return self._jwks_cache[0]
        data, _ = await self._request_json("GET", "/v1/jwks")
        if not data or not isinstance(data.get("keys"), list):
            raise RuntimeError("Invalid JWKS response")
        self._jwks_cache = (data, time.time() * 1000)
        return data

    async def _fetch_and_verify_snapshot(self, tenant_id: str | None = None) -> None:
        existing = self._tenant_cache.get(tenant_id) if tenant_id else self._project_cache
        req_headers: dict[str, str] = {}
        if existing and existing.etag:
            req_headers["If-None-Match"] = existing.etag
        params = {"tenantId": tenant_id} if tenant_id else None
        data, etag = await self._request_json(
            "GET",
            "/v1/policies/snapshot",
            params=params,
            headers=req_headers,
            allow_not_modified=True,
        )
        if data is None and existing is not None:
            refreshed = _CachedSnapshot(
                policy=existing.policy,
                fetched_at_ms=time.time() * 1000,
                etag=etag or existing.etag,
            )
            if tenant_id:
                self._set_tenant_cache(tenant_id, refreshed)
            else:
                self._project_cache = refreshed
            return

        signed = (data or {}).get("signedSnapshot")
        if signed is None:
            if not tenant_id:
                raise RuntimeError("Project default policy snapshot was null")
            self._set_tenant_cache(
                tenant_id,
                _CachedSnapshot(policy=None, fetched_at_ms=time.time() * 1000, etag=etag),
            )
            return

        jwks = await self._get_jwks(False)
        verified = verify_policy_snapshot(
            token=signed,
            jwks=jwks,
            expected_issuer=self._expected_issuer,
            expected_project_id=self._expected_project_id,
        )
        if not verified.valid and verified.code == "unknown_kid":
            jwks = await self._get_jwks(True)
            verified = verify_policy_snapshot(
                token=signed,
                jwks=jwks,
                expected_issuer=self._expected_issuer,
                expected_project_id=self._expected_project_id,
            )
        if not verified.valid or not verified.claims:
            raise RuntimeError(f"Policy snapshot signature verification failed: {verified.code}")

        entry = _CachedSnapshot(
            policy=verified.claims["policy"],
            fetched_at_ms=time.time() * 1000,
            etag=etag,
        )
        if tenant_id:
            self._set_tenant_cache(tenant_id, entry)
        else:
            self._project_cache = entry

    async def sync(self, *, tenant_id: str | None = None) -> None:
        await self._get_jwks(True)
        await self._fetch_and_verify_snapshot(None)
        if tenant_id:
            await self._fetch_and_verify_snapshot(tenant_id)

    def _schedule_refresh(self, tenant_id: str | None) -> None:
        async def _runner() -> None:
            try:
                await self._fetch_and_verify_snapshot(tenant_id)
            except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                if self._on_transport_error:
                    self._on_transport_error(exc, {"operation": "policy_refresh", "tenantId": tenant_id})

        task = asyncio.create_task(_runner())
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _resolve_policies(
        self, tenant_id: str
    ) -> tuple[dict[str, Any], dict[str, Any] | None, bool]:
        now_ms = time.time() * 1000
        evaluated_locally = True

        proj_age = (now_ms - self._project_cache.fetched_at_ms) if self._project_cache else float("inf")
        if not self._project_cache or not self._project_cache.policy or proj_age > self._max_stale_ms:
            evaluated_locally = False
            await self._fetch_and_verify_snapshot(None)
        elif proj_age > self._refresh_interval_ms:
            self._schedule_refresh(None)

        cached_tenant = self._tenant_cache.get(tenant_id)
        ten_age = (now_ms - cached_tenant.fetched_at_ms) if cached_tenant else float("inf")
        if not cached_tenant or ten_age > self._max_stale_ms:
            evaluated_locally = False
            await self._fetch_and_verify_snapshot(tenant_id)
        elif ten_age > self._refresh_interval_ms:
            self._schedule_refresh(tenant_id)

        if not self._project_cache or not self._project_cache.policy:
            raise RuntimeError("Project default policy unavailable")
        tenant_entry = self._tenant_cache.get(tenant_id)
        return self._project_cache.policy, (tenant_entry.policy if tenant_entry else None), evaluated_locally

    async def _reserve_counter(
        self, plan: CounterCheckPlan, caller_idempotency_key: str | None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "bucketKey": plan.bucket_key,
            "limit": plan.max,
            "windowSeconds": plan.window_seconds,
            "amount": int(plan.amount) if float(plan.amount).is_integer() else plan.amount,
        }
        if caller_idempotency_key:
            body["idempotencyKey"] = f"{caller_idempotency_key}:{plan.rule_id}"
        data, _ = await self._request_json("POST", "/v1/counters/reserve", json_body=body)
        if not data or not isinstance(data.get("allowed"), bool):
            raise RuntimeError("Invalid counter reserve response")
        return data

    async def _consume_nonce(self, jti: str, ttl_seconds: int) -> bool:
        if self._nonce_store is not None:
            return await self._nonce_store(jti, ttl_seconds)
        data, _ = await self._request_json(
            "POST", "/v1/tokens/consume", json_body={"jti": jti, "ttlSeconds": ttl_seconds}
        )
        if not data or not isinstance(data.get("consumed"), bool):
            raise RuntimeError("Invalid token consume response")
        return bool(data["consumed"])

    def _build_degraded(self, fail_mode: FailMode, started: float) -> dict[str, Any]:
        latency_ms = max(0.0, (time.perf_counter() - started) * 1000.0)
        if fail_mode == "open":
            return {
                "decision": "allow",
                "reasonCode": "fail_open_fallback",
                "meta": {"evaluatedLocally": False, "latencyMs": latency_ms, "degraded": True},
            }
        return {
            "decision": "deny",
            "reasonCode": "guardrail_unavailable",
            "message": "Unable to verify action policy right now. Please try again.",
            "meta": {"evaluatedLocally": False, "latencyMs": latency_ms, "degraded": True},
        }

    async def evaluate(
        self,
        *,
        action: str | ActionDefinition,
        tenant_id: str,
        caller: CallerContext | dict[str, Any],
        params: dict[str, Any] | None = None,
        environment: str | None = None,
        resource_scope: str | None = None,
        idempotency_key: str | None = None,
        approval_token: str | None = None,
        fail_mode: FailMode | None = None,
        summary: str | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        action_def = action if isinstance(action, ActionDefinition) else None
        action_key = action_def.action if action_def else str(action)
        risk_tags = action_def.risk_tags if action_def else []
        effective_fail_mode: FailMode = fail_mode or (action_def.fail_mode if action_def else "closed")
        effective_env = environment or self.environment
        effective_params = params or {}
        caller_dict = caller.to_dict() if isinstance(caller, CallerContext) else dict(caller)

        try:
            project_policy, tenant_policy, evaluated_locally = await self._resolve_policies(tenant_id)
        except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
            if self._on_transport_error:
                self._on_transport_error(exc, {"operation": "resolve_policies", "action": action_key, "tenantId": tenant_id})
            return self._build_degraded(effective_fail_mode, started)

        context_dict: dict[str, Any] = {"environment": effective_env}
        if resource_scope is not None:
            context_dict["resourceScope"] = resource_scope

        core = evaluate_policy(
            {
                "action": {"key": action_key, "riskTags": risk_tags},
                "tenantId": tenant_id,
                "params": effective_params,
                "caller": caller_dict,
                "context": context_dict,
            },
            project_policy,
            tenant_policy,
        )

        # 1. Policy deny ALWAYS wins (never consume jti, zero hops).
        if core.decision == "deny":
            out: dict[str, Any] = {
                "decision": "deny",
                "reasonCode": core.reason_code,
                "message": "This action is not permitted by the current policy.",
                "policyVersion": core.policy_version,
                "meta": {
                    "evaluatedLocally": evaluated_locally,
                    "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                },
            }
            if core.matched_rule_id:
                out["matchedRuleId"] = core.matched_rule_id
            return out

        deny_counters = [c for c in core.counter_checks if c.on_exceed == "deny"]
        approval_counters = [c for c in core.counter_checks if c.on_exceed == "require_approval"]

        # 2. Approval token retry path
        if approval_token:
            try:
                jwks = await self._get_jwks(False)
            except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                if self._on_transport_error:
                    self._on_transport_error(exc, {"operation": "get_jwks", "action": action_key, "tenantId": tenant_id})
                return self._build_degraded(effective_fail_mode, started)

            verified = verify_approval_token(
                token=approval_token,
                jwks=jwks,
                expected_tenant_id=tenant_id,
                expected_action=action_key,
                params=effective_params,
                expected_project_id=self._expected_project_id or project_policy["projectId"],
                expected_issuer=self._expected_issuer,
                expected_caller_id=str(caller_dict["id"]),
            )
            if not verified.valid and verified.code == "unknown_kid":
                try:
                    jwks = await self._get_jwks(True)
                    evaluated_locally = False
                    verified = verify_approval_token(
                        token=approval_token,
                        jwks=jwks,
                        expected_tenant_id=tenant_id,
                        expected_action=action_key,
                        params=effective_params,
                        expected_project_id=self._expected_project_id or project_policy["projectId"],
                        expected_issuer=self._expected_issuer,
                        expected_caller_id=str(caller_dict["id"]),
                    )
                except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                    if self._on_transport_error:
                        self._on_transport_error(exc, {"operation": "refresh_jwks", "action": action_key, "tenantId": tenant_id})
                    return self._build_degraded(effective_fail_mode, started)

            if not verified.valid or not verified.claims:
                reason = (
                    "params_mismatch"
                    if verified.code == "params_mismatch"
                    else "approval_token_expired"
                    if verified.code == "expired"
                    else "approval_token_invalid"
                )
                return {
                    "decision": "deny",
                    "reasonCode": reason,
                    "message": verified.message or "Approval token is invalid.",
                    "policyVersion": core.policy_version,
                    "meta": {
                        "evaluatedLocally": evaluated_locally,
                        "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                    },
                }

            needs_approval_gate = core.decision == "require_approval" or len(approval_counters) > 0
            if needs_approval_gate:
                remaining_ttl = max(1, int(verified.claims["exp"]) - int(time.time()))
                try:
                    if self._nonce_store is None:
                        evaluated_locally = False
                    consumed = await self._consume_nonce(str(verified.claims["jti"]), remaining_ttl)
                except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                    if self._on_transport_error:
                        self._on_transport_error(exc, {"operation": "consume_nonce", "action": action_key, "tenantId": tenant_id})
                    return self._build_degraded(effective_fail_mode, started)

                if not consumed:
                    return {
                        "decision": "deny",
                        "reasonCode": "approval_token_replayed",
                        "message": "This approval token has already been used.",
                        "policyVersion": core.policy_version,
                        "meta": {
                            "evaluatedLocally": evaluated_locally,
                            "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                        },
                    }

            reserved_counter: dict[str, Any] | None = None
            for plan in deny_counters:
                evaluated_locally = False
                try:
                    res = await self._reserve_counter(plan, idempotency_key)
                except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                    if self._on_transport_error:
                        self._on_transport_error(exc, {"operation": "counter_reserve", "action": action_key, "tenantId": tenant_id})
                    return self._build_degraded(effective_fail_mode, started)
                if not res["allowed"]:
                    counter_info: dict[str, Any] = {
                        "ruleId": plan.rule_id,
                        "current": res["current"],
                        "max": plan.max,
                        "windowSeconds": plan.window_seconds,
                    }
                    if "retryAfterSeconds" in res:
                        counter_info["retryAfterSeconds"] = res["retryAfterSeconds"]
                    return {
                        "decision": "deny",
                        "reasonCode": "rate_limit_exceeded",
                        "message": "Action limit exceeded for the current window.",
                        "matchedRuleId": plan.rule_id,
                        "policyVersion": core.policy_version,
                        "counter": counter_info,
                        "meta": {
                            "evaluatedLocally": False,
                            "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                        },
                    }
                reserved_counter = {
                    "ruleId": plan.rule_id,
                    "current": res["current"],
                    "max": plan.max,
                    "windowSeconds": plan.window_seconds,
                }

            result: dict[str, Any] = {
                "decision": "allow",
                "reasonCode": "approval_verified" if needs_approval_gate else core.reason_code,
                "policyVersion": core.policy_version,
                "meta": {
                    "evaluatedLocally": evaluated_locally,
                    "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                },
            }
            if needs_approval_gate:
                result["approval"] = {
                    "approvalId": verified.claims["approval_id"],
                    "approverRef": verified.claims["approver_ref"],
                    "jti": verified.claims["jti"],
                }
            if reserved_counter:
                result["counter"] = reserved_counter
            return result

        async def _request_approval(reason_code: str, matched_rule_id: str | None) -> dict[str, Any]:
            params_hash = compute_params_hash(action_key, effective_params)
            redacted = redact_params(effective_params, action_def.redact_paths if action_def else None)
            effective_summary = (
                summary
                if summary is not None
                else (
                    action_def.summary(effective_params)
                    if action_def and action_def.summary
                    else f"Execute action {action_key}"
                )
            )
            payload: dict[str, Any] = {
                "tenantId": tenant_id,
                "action": action_key,
                "riskTags": risk_tags,
                "params": redacted,
                "paramsHash": params_hash,
                "summary": effective_summary,
                "caller": caller_dict,
                "environment": effective_env,
            }
            if resource_scope is not None:
                payload["resourceScope"] = resource_scope
            if matched_rule_id is not None:
                payload["matchedRuleId"] = matched_rule_id
            if core.approval_ttl_seconds is not None:
                payload["ttlSeconds"] = core.approval_ttl_seconds
            if idempotency_key is not None:
                payload["idempotencyKey"] = idempotency_key

            try:
                data, _ = await self._request_json("POST", "/v1/approvals", json_body=payload)
                if not data or "approval" not in data:
                    raise RuntimeError("Invalid approval creation response")
                created = data["approval"]
                return {
                    "decision": "require_approval",
                    "reasonCode": reason_code,
                    "message": "This action requires approval before it can be executed.",
                    "policyVersion": core.policy_version,
                    "approval": {
                        "id": created["id"],
                        "status": "pending",
                        "action": action_key,
                        "paramsHash": params_hash,
                        "summary": effective_summary,
                        "expiresAt": created["expiresAt"],
                    },
                    "meta": {
                        "evaluatedLocally": False,
                        "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                    },
                }
            except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                if self._on_transport_error:
                    self._on_transport_error(exc, {"operation": "create_approval", "action": action_key, "tenantId": tenant_id})
                return self._build_degraded(effective_fail_mode, started)

        # 3. Static require_approval BEFORE reserving denyCounters (no premature burn)
        if core.decision == "require_approval":
            return await _request_approval(core.reason_code, core.matched_rule_id)

        # 4. Reserve denyCounters
        last_counter: dict[str, Any] | None = None
        for plan in deny_counters:
            evaluated_locally = False
            try:
                res = await self._reserve_counter(plan, idempotency_key)
            except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                if self._on_transport_error:
                    self._on_transport_error(exc, {"operation": "counter_reserve", "action": action_key, "tenantId": tenant_id})
                return self._build_degraded(effective_fail_mode, started)
            if not res["allowed"]:
                counter_info = {
                    "ruleId": plan.rule_id,
                    "current": res["current"],
                    "max": plan.max,
                    "windowSeconds": plan.window_seconds,
                }
                if "retryAfterSeconds" in res:
                    counter_info["retryAfterSeconds"] = res["retryAfterSeconds"]
                return {
                    "decision": "deny",
                    "reasonCode": "rate_limit_exceeded",
                    "message": "Action limit exceeded for the current window.",
                    "matchedRuleId": plan.rule_id,
                    "policyVersion": core.policy_version,
                    "counter": counter_info,
                    "meta": {
                        "evaluatedLocally": False,
                        "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
                    },
                }
            last_counter = {
                "ruleId": plan.rule_id,
                "current": res["current"],
                "max": plan.max,
                "windowSeconds": plan.window_seconds,
            }

        # 5. Reserve approvalCounters
        for plan in approval_counters:
            evaluated_locally = False
            try:
                res = await self._reserve_counter(plan, idempotency_key)
            except (httpx.HTTPError, LimitryApiError, RuntimeError, ValueError, OSError) as exc:
                if self._on_transport_error:
                    self._on_transport_error(exc, {"operation": "counter_reserve", "action": action_key, "tenantId": tenant_id})
                return self._build_degraded(effective_fail_mode, started)
            if not res["allowed"]:
                return await _request_approval("rate_limit_approval_required", plan.rule_id)
            last_counter = {
                "ruleId": plan.rule_id,
                "current": res["current"],
                "max": plan.max,
                "windowSeconds": plan.window_seconds,
            }

        # 6. Allowed
        out_allow: dict[str, Any] = {
            "decision": "allow",
            "reasonCode": core.reason_code,
            "policyVersion": core.policy_version,
            "meta": {
                "evaluatedLocally": evaluated_locally,
                "latencyMs": max(0.0, (time.perf_counter() - started) * 1000.0),
            },
        }
        if core.matched_rule_id:
            out_allow["matchedRuleId"] = core.matched_rule_id
        if last_counter:
            out_allow["counter"] = last_counter
        return out_allow


def create_limitry(**kwargs: Any) -> LimitryClient:
    return LimitryClient(**kwargs)
