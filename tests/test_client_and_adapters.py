import asyncio
import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from limitry import (
    CallerContext,
    GuardHttpRejection,
    WebhookVerificationError,
    construct_webhook_event,
    create_limitry,
    define_action,
    generate_ed25519_key_pair,
    limitry_guard,
    sign_approval_token,
    sign_policy_snapshot,
    sign_webhook_payload,
    verify_webhook_signature,
    wrap_mcp_tool,
)


def _create_mock_control_plane(project_policy: dict[str, Any]):
    pub, priv = generate_ed25519_key_pair("k_py_mock_1")
    state: dict[str, Any] = {
        "project_policy": project_policy,
        "tenant_policies": {},
        "pub": pub,
        "priv": priv,
        "all_keys": [pub],
        "counters": {},
        "counter_idem": set(),
        "spent_nonces": set(),
        "approvals": {},
        "calls": [],
        "fail_all": False,
        "seq": 0,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        state["calls"].append((request.method, request.url.path))
        if state["fail_all"]:
            return httpx.Response(503, json={"error": {"message": "Outage"}})

        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if request.method == "GET" and path == "/v1/jwks":
            return httpx.Response(200, json={"keys": state["all_keys"]})

        if request.method == "GET" and path == "/v1/policies/snapshot":
            tenant_id = request.url.params.get("tenantId")
            pol = state["tenant_policies"].get(tenant_id) if tenant_id else state["project_policy"]
            if pol is None:
                return httpx.Response(200, json={"signedSnapshot": None}, headers={"ETag": 'W/"none"'})
            signed = sign_policy_snapshot(
                state["priv"],
                iss=project_policy["projectId"],
                aud=project_policy["projectId"],
                policy=pol,
            )
            return httpx.Response(200, json={"signedSnapshot": signed}, headers={"ETag": f'W/"v{pol["version"]}"'})

        if request.method == "POST" and path == "/v1/counters/reserve":
            bucket = body["bucketKey"]
            limit = int(body["limit"])
            amount = body["amount"]
            idem = body.get("idempotencyKey")
            current = state["counters"].get(bucket, 0)
            if idem and idem in state["counter_idem"]:
                return httpx.Response(200, json={"allowed": True, "current": current})
            if current + amount > limit:
                return httpx.Response(200, json={"allowed": False, "current": current, "retryAfterSeconds": 90})
            state["counters"][bucket] = current + amount
            if idem:
                state["counter_idem"].add(idem)
            return httpx.Response(200, json={"allowed": True, "current": current + amount})

        if request.method == "POST" and path == "/v1/tokens/consume":
            jti = body["jti"]
            if jti in state["spent_nonces"]:
                return httpx.Response(200, json={"consumed": False})
            state["spent_nonces"].add(jti)
            return httpx.Response(200, json={"consumed": True})

        if request.method == "POST" and path == "/v1/approvals":
            state["seq"] += 1
            apr_id = f"apr_py_{state['seq']}"
            record = {
                "id": apr_id,
                "tenantId": body["tenantId"],
                "action": body["action"],
                "riskTags": body.get("riskTags", []),
                "status": "pending",
                "summary": body["summary"],
                "params": body.get("params", {}),
                "paramsHash": body["paramsHash"],
                "caller": body["caller"],
                "environment": body["environment"],
                "createdAt": "2026-12-21T16:00:00Z",
                "expiresAt": "2026-12-21T16:05:00Z",
            }
            state["approvals"][apr_id] = record
            return httpx.Response(201, json={"approval": record})

        if request.method == "POST" and path.endswith("/approve"):
            apr_id = path.split("/")[3]
            rec = state["approvals"][apr_id]
            rec["status"] = "approved"
            rec["approverRef"] = body["approverRef"]
            token = sign_approval_token(
                state["priv"],
                iss=project_policy["projectId"],
                aud=project_policy["projectId"],
                jti=f"jti_{apr_id}",
                approval_id=apr_id,
                tenant_id=rec["tenantId"],
                action=rec["action"],
                params_hash=rec["paramsHash"],
                caller_id=rec["caller"]["id"],
                approver_ref=body["approverRef"],
                ttl_seconds=300,
            )
            return httpx.Response(
                200,
                json={"approval": rec, "approvalToken": token, "expiresAt": rec["expiresAt"]},
            )

        return httpx.Response(404)

    return state, httpx.MockTransport(handler)


BASE_POLICY: dict[str, Any] = {
    "schemaVersion": 1,
    "projectId": "proj_py_test",
    "tenantId": None,
    "version": 1,
    "defaultEffect": "allow",
    "issuedAt": "2026-12-21T00:00:00Z",
    "rules": [
        {
            "id": "r_locked_addon_cap",
            "locked": True,
            "priority": 100,
            "match": {"actions": ["provision_addon"], "environments": ["production"]},
            "effect": "allow",
            "counter": {
                "id": "hourly_addons",
                "max": 2,
                "windowSeconds": 3600,
                "scope": "tenant",
                "onExceed": "deny",
            },
            "reasonCode": "addon_cap",
        },
        {
            "id": "r_addon_approval",
            "priority": 80,
            "match": {"actions": ["provision_addon"], "environments": ["production"]},
            "when": {"field": "params.monthlyCostCents", "op": "gte", "value": 5000},
            "effect": "require_approval",
            "reasonCode": "spend_threshold_exceeded",
        },
        {
            "id": "r_delete_db",
            "match": {"actions": ["delete_database"]},
            "effect": "require_approval",
            "reasonCode": "destructive_action",
        },
    ],
}


def test_python_client_local_eval_approval_loop_and_replay_precedence() -> None:
    async def run() -> None:
        state, transport = _create_mock_control_plane(BASE_POLICY)
        async with create_limitry(
            api_key="lmt_rt_test",
            base_url="https://control.example",
            transport=transport,
        ) as client:
            await client.sync(tenant_id="ten_1")
            state["calls"].clear()

            # Zero-hop local allow
            allowed = await client.evaluate(
                action="list_resources",
                tenant_id="ten_1",
                caller=CallerContext(id="agent_1", type="agent"),
            )
            assert allowed["decision"] == "allow"
            assert allowed["meta"]["evaluatedLocally"] is True
            assert len(state["calls"]) == 0
            assert "limitry" not in json.dumps(allowed).lower()

            # Static require_approval must NOT burn locked denyCounter prematurely
            provision = define_action("provision_addon", risk_tags=["financial", "production"])
            req = await client.evaluate(
                action=provision,
                tenant_id="ten_1",
                caller=CallerContext(id="agent_1", type="agent"),
                params={"addonId": "dedicated-ip", "monthlyCostCents": 9900},
            )
            assert req["decision"] == "require_approval"
            assert len(state["counters"]) == 0
            assert "limitry" not in json.dumps(req).lower()

            approved = await client.approvals.approve(
                req["approval"]["id"], tenant_id="ten_1", approver_ref="usr_admin"
            )
            token = approved["approvalToken"]

            # Tampered params rejected locally without burning jti or counter
            tampered = await client.evaluate(
                action=provision,
                tenant_id="ten_1",
                caller=CallerContext(id="agent_1", type="agent"),
                params={"addonId": "dedicated-ip", "monthlyCostCents": 99900},
                approval_token=token,
                fail_mode="open",
            )
            assert tampered["decision"] == "deny"
            assert tampered["reasonCode"] == "params_mismatch"
            assert len(state["spent_nonces"]) == 0
            assert len(state["counters"]) == 0

            # Valid retry consumes jti and increments locked denyCounter once
            ok = await client.evaluate(
                action=provision,
                tenant_id="ten_1",
                caller=CallerContext(id="agent_1", type="agent"),
                params={"addonId": "dedicated-ip", "monthlyCostCents": 9900},
                approval_token=token,
            )
            assert ok["decision"] == "allow"
            assert ok["reasonCode"] == "approval_verified"
            assert ok["counter"]["current"] == 1
            counters_snapshot = dict(state["counters"])

            # Replayed token rejected BEFORE reserving denyCounter (no budget burn!)
            replayed = await client.evaluate(
                action=provision,
                tenant_id="ten_1",
                caller=CallerContext(id="agent_1", type="agent"),
                params={"addonId": "dedicated-ip", "monthlyCostCents": 9900},
                approval_token=token,
                fail_mode="open",
            )
            assert replayed["decision"] == "deny"
            assert replayed["reasonCode"] == "approval_token_replayed"
            assert state["counters"] == counters_snapshot

            # Outage fail-closed vs fail-open
            state["fail_all"] = True
            closed = await client.evaluate(
                action="delete_database",
                tenant_id="ten_cold",
                caller=CallerContext(id="agent_1", type="agent"),
                fail_mode="closed",
            )
            assert closed["decision"] == "deny"
            assert closed["reasonCode"] == "guardrail_unavailable"

            opened = await client.evaluate(
                action="delete_database",
                tenant_id="ten_cold",
                caller=CallerContext(id="agent_1", type="agent"),
                fail_mode="open",
            )
            assert opened["decision"] == "allow"
            assert opened["reasonCode"] == "fail_open_fallback"

    asyncio.run(run())


def test_python_webhooks_fastapi_and_fastmcp_adapters() -> None:
    # 1. Webhooks
    sample_event = {
        "id": "evt_py_1",
        "apiVersion": "2026-01",
        "type": "approval.requested",
        "createdAt": "2026-12-21T16:00:00Z",
        "projectId": "proj_py_test",
        "tenantId": "ten_1",
        "data": {"approval": {"id": "apr_1", "status": "pending"}},
    }
    raw = json.dumps(sample_event)
    ts = 1797880000
    sig = sign_webhook_payload(raw, ts, "whsec_new")
    ev = construct_webhook_event(
        raw_body=raw,
        headers={"X-Limitry-Signature": f"v1=deadbeef {sig}", "X-Limitry-Timestamp": str(ts)},
        secret=["whsec_old", "whsec_new"],
        now_seconds=ts + 10,
    )
    assert ev["id"] == "evt_py_1"

    stale = verify_webhook_signature(
        raw_body=raw,
        headers={"X-Limitry-Signature": sig, "X-Limitry-Timestamp": str(ts)},
        secret="whsec_new",
        now_seconds=ts + 900,
    )
    assert not stale.valid
    assert stale.code == "timestamp_out_of_tolerance"

    with pytest.raises(WebhookVerificationError):
        construct_webhook_event(
            raw_body=raw + " ",
            headers={"X-Limitry-Signature": sig, "X-Limitry-Timestamp": str(ts)},
            secret="whsec_new",
            now_seconds=ts + 5,
        )

    # 2. FastAPI dependency & FastMCP tool wrapper
    async def run_adapters() -> None:
        _state, transport = _create_mock_control_plane(BASE_POLICY)
        async with create_limitry(
            api_key="lmt_rt_test",
            base_url="https://control.example",
            transport=transport,
        ) as client:
            dep = limitry_guard(
                client=client,
                action="delete_database",
                get_tenant_id=lambda _r: "ten_1",
                get_caller=lambda _r: CallerContext(id="agent_1", type="agent"),
                get_params=lambda _r: {"databaseId": "db_prod_1"},
            )
            fake_req = SimpleNamespace(headers={}, state=SimpleNamespace())
            with pytest.raises(GuardHttpRejection) as exc_info:
                await dep(fake_req)
            assert exc_info.value.status_code == 403
            assert "limitry" not in json.dumps(exc_info.value.body).lower()
            apr_id = exc_info.value.body["error"]["approval_id"]

            approved = await client.approvals.approve(apr_id, tenant_id="ten_1", approver_ref="usr_1")
            retry_req = SimpleNamespace(
                headers={"x-approval-token": approved["approvalToken"]},
                state=SimpleNamespace(),
            )
            allowed = await dep(retry_req)
            assert allowed is not None
            assert allowed["decision"] == "allow"

            # FastMCP wrapper strips approvalToken before params_hash and handler
            received: list[dict[str, Any]] = []

            @wrap_mcp_tool(
                client=client,
                action="delete_database",
                get_tenant_id=lambda _a: "ten_1",
                get_caller=lambda _a: CallerContext(id="agent_1", type="agent"),
            )
            async def delete_database(**kwargs: Any) -> dict[str, Any]:
                received.append(kwargs)
                return {"content": [{"type": "text", "text": f"Deleted {kwargs['databaseId']}"}]}

            first = await delete_database(databaseId="db_prod_2")
            assert first["isError"] is True
            assert "limitry" not in json.dumps(first).lower()
            mcp_apr_id = first["structuredContent"]["approvalId"]

            mcp_approved = await client.approvals.approve(
                mcp_apr_id, tenant_id="ten_1", approver_ref="usr_1"
            )
            second = await delete_database(
                databaseId="db_prod_2", approvalToken=mcp_approved["approvalToken"]
            )
            assert "isError" not in second
            assert received == [{"databaseId": "db_prod_2"}]

    asyncio.run(run_adapters())


def test_fastapi_guard_callbacks_must_raise_to_block() -> None:
    deny_policy: dict[str, Any] = {
        **BASE_POLICY,
        "rules": [
            *BASE_POLICY["rules"],
            {
                "id": "r_hard_deny",
                "priority": 200,
                "match": {"actions": ["purge_all"]},
                "effect": "deny",
                "reasonCode": "forbidden_action",
            },
        ],
    }

    class CustomBlockedError(Exception):
        pass

    async def run() -> None:
        _state, transport = _create_mock_control_plane(deny_policy)
        async with create_limitry(
            api_key="lmt_rt_test",
            base_url="https://control.example",
            transport=transport,
        ) as client:
            # Returning a value from on_require_approval must fail closed with RuntimeError
            bad_approval_dep = limitry_guard(
                client=client,
                action="delete_database",
                get_tenant_id=lambda _r: "ten_1",
                get_caller=lambda _r: CallerContext(id="agent_1", type="agent"),
                on_require_approval=lambda _r, dec: {"error": dec["reasonCode"]},
            )
            with pytest.raises(RuntimeError, match="must raise|returned without raising"):
                await bad_approval_dep(SimpleNamespace(headers={}, state=SimpleNamespace()))

            # Returning a value from on_deny must fail closed with RuntimeError
            bad_deny_dep = limitry_guard(
                client=client,
                action="purge_all",
                get_tenant_id=lambda _r: "ten_1",
                get_caller=lambda _r: CallerContext(id="agent_1", type="agent"),
                on_deny=lambda _r, dec: {"error": dec["reasonCode"]},
            )
            with pytest.raises(RuntimeError, match="must raise|returned without raising"):
                await bad_deny_dep(SimpleNamespace(headers={}, state=SimpleNamespace()))

            # Raising inside on_deny propagates cleanly
            def _raise_custom(_req: Any, _dec: dict[str, Any]) -> None:
                raise CustomBlockedError("blocked")

            good_deny_dep = limitry_guard(
                client=client,
                action="purge_all",
                get_tenant_id=lambda _r: "ten_1",
                get_caller=lambda _r: CallerContext(id="agent_1", type="agent"),
                on_deny=_raise_custom,
            )
            with pytest.raises(CustomBlockedError, match="blocked"):
                await good_deny_dep(SimpleNamespace(headers={}, state=SimpleNamespace()))

    asyncio.run(run())
