import json
import math
import time
from pathlib import Path

import pytest

from limitry import (
    CanonicalizationError,
    base64url_decode,
    build_params_hash_preimage,
    canonicalize_params,
    compute_params_hash,
    evaluate_policy,
    generate_ed25519_key_pair,
    redact_params,
    sign_approval_token,
    sign_policy_snapshot,
    verify_approval_token,
    verify_policy_snapshot,
)

_MIRROR_VECTORS_DIR = Path(__file__).resolve().parents[1] / "test-vectors"
_MONOREPO_VECTORS_DIR = Path(__file__).resolve().parents[2] / "test-vectors"
VECTORS_DIR = _MIRROR_VECTORS_DIR if _MIRROR_VECTORS_DIR.exists() else _MONOREPO_VECTORS_DIR


def test_canonicalize_params_matches_shared_vectors() -> None:
    data = json.loads((VECTORS_DIR / "canonical-params.json").read_text(encoding="utf-8"))
    for case in data["cases"]:
        assert canonicalize_params(case["input"]) == case["expected"], case["name"]


def test_params_hash_matches_shared_vectors() -> None:
    data = json.loads((VECTORS_DIR / "params-hash.json").read_text(encoding="utf-8"))
    for case in data["cases"]:
        assert build_params_hash_preimage(case["action"], case["params"]) == case["expectedPreimage"], case["name"]
        assert compute_params_hash(case["action"], case["params"]) == case["expectedHash"], case["name"]


def test_policy_eval_matches_shared_vectors() -> None:
    data = json.loads((VECTORS_DIR / "policy-eval.json").read_text(encoding="utf-8"))
    for case in data["cases"]:
        result = evaluate_policy(case["input"], case["projectPolicy"], case["tenantPolicy"])
        expected = case["expected"]
        assert result.decision == expected["decision"], case["name"]
        assert result.reason_code == expected["reasonCode"], case["name"]
        if "matchedRuleId" in expected:
            assert result.matched_rule_id == expected["matchedRuleId"], case["name"]
        if "approvalTtlSeconds" in expected:
            assert result.approval_ttl_seconds == expected["approvalTtlSeconds"], case["name"]
        assert [c.to_wire_dict() for c in result.counter_checks] == expected["counterChecks"], case["name"]


def test_approval_tokens_match_shared_vectors() -> None:
    data = json.loads((VECTORS_DIR / "approval-tokens.json").read_text(encoding="utf-8"))
    jwks = data["jwks"]
    now_seconds = data["nowSeconds"]
    for case in data["cases"]:
        result = verify_approval_token(
            token=case["token"],
            jwks=jwks,
            expected_project_id=case["expectedProjectId"],
            expected_tenant_id=case["expectedTenantId"],
            expected_action=case["expectedAction"],
            expected_caller_id=case.get("expectedCallerId"),
            params=case["params"],
            now_seconds=now_seconds,
        )
        assert result.valid is case["expectedValid"], case["name"]
        if result.valid:
            assert result.claims is not None
            assert result.claims["jti"] == case["expectedJti"], case["name"]
        elif "expectedCode" in case:
            assert result.code == case["expectedCode"], case["name"]


def test_canonical_edge_cases_and_redaction() -> None:
    assert canonicalize_params({"a": -0.0, "b": 100.0}) == '{"a":0,"b":100}'
    with pytest.raises(CanonicalizationError):
        canonicalize_params({"bad": math.nan})
    with pytest.raises(CanonicalizationError):
        canonicalize_params({"bad": math.inf})

    params = {"subject": "Update", "credentials": {"secret": "tok_123"}}
    h_before = compute_params_hash("send_broadcast_email", params)
    redacted = redact_params(params, ["credentials.secret", "__proto__.x"])
    assert redacted["credentials"]["secret"] == "[REDACTED]"
    assert params["credentials"]["secret"] == "tok_123"
    assert compute_params_hash("send_broadcast_email", params) == h_before


def test_strict_base64url_and_caller_id_enforcement_and_snapshot_verify() -> None:
    # Non-canonical trailing padding bits must be rejected
    with pytest.raises(ValueError, match="Non-canonical"):
        base64url_decode("AB")  # 1 byte = 8 bits; 2nd char lower 4 bits must be 0000 ('A'..'Q' step 16)

    pub, priv = generate_ed25519_key_pair("k_py_1")
    params_hash = compute_params_hash("delete_database", {"databaseId": "db_1"})

    token = sign_approval_token(
        priv,
        iss="proj_py",
        aud="proj_py",
        jti="jti_py_1",
        approval_id="apr_py_1",
        tenant_id="ten_1",
        action="delete_database",
        params_hash=params_hash,
        caller_id="agent_bound",
        approver_ref="usr_1",
        ttl_seconds=300,
    )

    # Omitting expected_caller_id on a caller-bound token MUST fail with caller_mismatch
    missing_caller = verify_approval_token(
        token=token,
        jwks={"keys": [pub]},
        expected_project_id="proj_py",
        expected_tenant_id="ten_1",
        expected_action="delete_database",
        params={"databaseId": "db_1"},
    )
    assert not missing_caller.valid
    assert missing_caller.code == "caller_mismatch"

    ok = verify_approval_token(
        token=token,
        jwks={"keys": [pub]},
        expected_project_id="proj_py",
        expected_tenant_id="ten_1",
        expected_action="delete_database",
        expected_caller_id="agent_bound",
        params={"databaseId": "db_1"},
    )
    assert ok.valid

    # Policy snapshot signing & verification
    policy = {
        "schemaVersion": 1,
        "projectId": "proj_py",
        "tenantId": None,
        "version": 1,
        "defaultEffect": "allow",
        "issuedAt": "2026-12-21T00:00:00Z",
        "rules": [],
    }
    snap = sign_policy_snapshot(priv, iss="proj_py", aud="proj_py", policy=policy)
    snap_res = verify_policy_snapshot(token=snap, jwks={"keys": [pub]}, expected_project_id="proj_py")
    assert snap_res.valid
    assert snap_res.claims is not None
    assert snap_res.claims["policy"] == policy


def test_local_policy_eval_under_1ms_average() -> None:
    data = json.loads((VECTORS_DIR / "policy-eval.json").read_text(encoding="utf-8"))
    tc = data["cases"][1]
    start = time.perf_counter()
    for _ in range(1000):
        evaluate_policy(tc["input"], tc["projectPolicy"], tc["tenantPolicy"])
    avg_ms = ((time.perf_counter() - start) * 1000.0) / 1000.0
    assert avg_ms < 1.0
