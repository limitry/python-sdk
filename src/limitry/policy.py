from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Literal

RiskTag = Literal[
    "financial",
    "destructive",
    "external_comms",
    "security",
    "velocity",
    "production",
]
FailMode = Literal["closed", "open"]
DecisionOutcome = Literal["allow", "deny", "require_approval"]
CallerType = Literal["agent", "api_key", "service", "human"]

_FORBIDDEN_SEGMENTS = frozenset({"__proto__", "constructor", "prototype"})


@dataclass(frozen=True)
class CounterCheckPlan:
    rule_id: str
    bucket_key: str
    max: int
    window_seconds: int
    amount: float
    on_exceed: Literal["deny", "require_approval"]
    locked: bool = False

    def to_wire_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ruleId": self.rule_id,
            "bucketKey": self.bucket_key,
            "max": self.max,
            "windowSeconds": self.window_seconds,
            "amount": int(self.amount) if float(self.amount).is_integer() else self.amount,
            "onExceed": self.on_exceed,
        }
        if self.locked:
            out["locked"] = True
        return out


@dataclass(frozen=True)
class CoreEvaluationResult:
    decision: DecisionOutcome
    reason_code: str
    policy_version: int
    matched_rule_id: str | None = None
    approval_ttl_seconds: int | None = None
    counter_checks: list[CounterCheckPlan] = field(default_factory=list)


def _resolve_field_path(eval_input: dict[str, Any], field_path: str) -> Any:
    segments = field_path.split(".")
    if not segments or any(not s or s in _FORBIDDEN_SEGMENTS for s in segments):
        return None
    root = {
        "params": eval_input.get("params", {}),
        "caller": eval_input.get("caller", {}),
        "context": eval_input.get("context", {}),
        "action": eval_input.get("action", {}),
        "tenantId": eval_input.get("tenantId"),
    }
    current: Any = root
    for seg in segments:
        if not isinstance(current, dict) or seg not in current:
            return None
        current = current[seg]
    return current


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _evaluate_field_condition(eval_input: dict[str, Any], cond: dict[str, Any]) -> bool:
    actual = _resolve_field_path(eval_input, cond["field"])
    op = cond["op"]
    expected = cond.get("value")

    if op == "exists":
        want_exists = True if "value" not in cond or expected is None else bool(expected)
        does_exist = actual is not None
        return does_exist if want_exists else not does_exist
    if op == "eq":
        return actual == expected and type(actual) is not bool if isinstance(expected, (int, float)) and not isinstance(expected, bool) else actual == expected and not (isinstance(actual, bool) ^ isinstance(expected, bool))
    if op == "neq":
        return not _evaluate_field_condition(eval_input, {**cond, "op": "eq"})
    if op == "gt":
        return _is_number(actual) and _is_number(expected) and actual > expected
    if op == "gte":
        return _is_number(actual) and _is_number(expected) and actual >= expected
    if op == "lt":
        return _is_number(actual) and _is_number(expected) and actual < expected
    if op == "lte":
        return _is_number(actual) and _is_number(expected) and actual <= expected
    if op == "in":
        return isinstance(expected, list) and any(
            _evaluate_field_condition(eval_input, {"field": cond["field"], "op": "eq", "value": item})
            for item in expected
        )
    if op == "not_in":
        return isinstance(expected, list) and not _evaluate_field_condition(
            eval_input, {**cond, "op": "in"}
        )
    if op == "contains":
        if isinstance(actual, str) and isinstance(expected, str):
            return expected in actual
        if isinstance(actual, list):
            return expected in actual
        return False
    if op == "starts_with":
        return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)
    if op == "ends_with":
        return isinstance(actual, str) and isinstance(expected, str) and actual.endswith(expected)
    return False


def _evaluate_condition_expr(eval_input: dict[str, Any], expr: dict[str, Any]) -> bool:
    if "all" in expr:
        return all(_evaluate_condition_expr(eval_input, child) for child in expr["all"])
    if "any" in expr:
        return any(_evaluate_condition_expr(eval_input, child) for child in expr["any"])
    if "not" in expr:
        return not _evaluate_condition_expr(eval_input, expr["not"])
    return _evaluate_field_condition(eval_input, expr)


def _matches_action_pattern(action_key: str, pattern: str) -> bool:
    if pattern == "*" or pattern == action_key:
        return True
    if pattern.endswith(".*"):
        return action_key.startswith(pattern[:-1])
    return False


def _rule_matches(eval_input: dict[str, Any], rule: dict[str, Any]) -> bool:
    if rule.get("enabled") is False:
        return False

    match = rule.get("match") or {}
    action = eval_input.get("action") or {}
    caller = eval_input.get("caller") or {}
    context = eval_input.get("context") or {}

    actions = match.get("actions")
    if actions:
        action_key = str(action.get("key", ""))
        if not any(_matches_action_pattern(action_key, pat) for pat in actions):
            return False

    risk_tags = match.get("riskTags")
    if risk_tags:
        action_tags = action.get("riskTags") or []
        if not any(tag in action_tags for tag in risk_tags):
            return False

    environments = match.get("environments")
    if environments and context.get("environment") not in environments:
        return False

    caller_types = match.get("callerTypes")
    if caller_types and caller.get("type") not in caller_types:
        return False

    when = rule.get("when")
    return when is None or _evaluate_condition_expr(eval_input, when)


def _sort_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    indexed = list(enumerate(rules))
    indexed.sort(key=lambda pair: (-(pair[1].get("priority") or 0), pair[0]))
    return [rule for _, rule in indexed]


def _resolve_counter_amount(eval_input: dict[str, Any], counter: dict[str, Any]) -> float:
    amount = counter.get("amount")
    if amount is None:
        return 1
    if _is_number(amount):
        return float(amount) if math.isfinite(amount) and amount > 0 else 1
    if isinstance(amount, dict) and "field" in amount:
        raw = _resolve_field_path(eval_input, str(amount["field"]))
        if _is_number(raw) and math.isfinite(raw) and raw > 0:
            return float(raw)
        fallback = amount.get("default", 1)
        if _is_number(fallback) and math.isfinite(fallback) and fallback > 0:
            return float(fallback)
    return 1


def _build_bucket_key(
    project_id: str, rule_id: str, counter: dict[str, Any], eval_input: dict[str, Any]
) -> str:
    scope = counter.get("scope") or "tenant"
    counter_id = counter["id"]
    tenant_id = eval_input.get("tenantId", "")
    caller_id = (eval_input.get("caller") or {}).get("id", "")
    if scope == "project":
        return f"p:{project_id}:r:{rule_id}:c:{counter_id}"
    if scope == "caller":
        return f"p:{project_id}:r:{rule_id}:c:{counter_id}:caller:{caller_id}"
    if scope == "tenant_caller":
        return f"p:{project_id}:r:{rule_id}:c:{counter_id}:t:{tenant_id}:caller:{caller_id}"
    return f"p:{project_id}:r:{rule_id}:c:{counter_id}:t:{tenant_id}"


def _build_counter_plan(
    project_id: str, rule: dict[str, Any], eval_input: dict[str, Any], locked: bool
) -> CounterCheckPlan | None:
    counter = rule.get("counter")
    if not counter:
        return None
    on_exceed = counter.get("onExceed") or "deny"
    return CounterCheckPlan(
        rule_id=rule["id"],
        bucket_key=_build_bucket_key(project_id, rule["id"], counter, eval_input),
        max=int(counter["max"]),
        window_seconds=int(counter["windowSeconds"]),
        amount=_resolve_counter_amount(eval_input, counter),
        on_exceed=on_exceed,
        locked=locked,
    )


def _clamp_ttl(seconds: Any) -> int | None:
    if not _is_number(seconds) or not math.isfinite(seconds):
        return None
    return max(60, min(600, int(seconds)))


def evaluate_policy(
    eval_input: dict[str, Any],
    project_policy: dict[str, Any],
    tenant_policy: dict[str, Any] | None = None,
) -> CoreEvaluationResult:
    """Pure, synchronous (<1ms) 4-phase policy evaluator matching @limitry/sdk/core."""
    project_id = str(project_policy["projectId"])
    project_version = int(project_policy["version"])
    effective_version = int(tenant_policy["version"]) if tenant_policy else project_version
    project_rules: list[dict[str, Any]] = list(project_policy.get("rules") or [])

    # Phase 1: Locked project safety floors
    locked_rules = _sort_rules([r for r in project_rules if r.get("locked") is True])
    locked_approval_rule: dict[str, Any] | None = None
    locked_counter_checks: list[CounterCheckPlan] = []
    seen_counter_ids: set[str] = set()

    for rule in locked_rules:
        if not _rule_matches(eval_input, rule):
            continue
        if rule["effect"] == "deny":
            return CoreEvaluationResult(
                decision="deny",
                reason_code=rule["reasonCode"],
                matched_rule_id=rule["id"],
                policy_version=project_version,
                counter_checks=[],
            )
        if rule["effect"] == "require_approval" and locked_approval_rule is None:
            locked_approval_rule = rule
        plan = _build_counter_plan(project_id, rule, eval_input, locked=True)
        if plan and plan.rule_id not in seen_counter_ids:
            seen_counter_ids.add(plan.rule_id)
            locked_counter_checks.append(plan)

    # Phase 2: Tenant override rules
    winning_rule: dict[str, Any] | None = None
    winning_version = effective_version

    if tenant_policy:
        for rule in _sort_rules(list(tenant_policy.get("rules") or [])):
            if _rule_matches(eval_input, rule):
                winning_rule = rule
                winning_version = int(tenant_policy["version"])
                break

    # Phase 3: Unlocked project default rules
    if winning_rule is None:
        unlocked_rules = _sort_rules([r for r in project_rules if r.get("locked") is not True])
        for rule in unlocked_rules:
            if _rule_matches(eval_input, rule):
                winning_rule = rule
                winning_version = project_version
                break

    # Phase 4: Default fallback & locked floor merge
    base_decision: DecisionOutcome = (
        winning_rule["effect"]
        if winning_rule
        else (
            tenant_policy.get("defaultEffect", project_policy.get("defaultEffect", "allow"))
            if tenant_policy
            else project_policy.get("defaultEffect", "allow")
        )
    )

    if base_decision == "deny":
        return CoreEvaluationResult(
            decision="deny",
            reason_code=winning_rule["reasonCode"] if winning_rule else "policy_default_deny",
            matched_rule_id=winning_rule["id"] if winning_rule else None,
            policy_version=winning_version,
            counter_checks=[],
        )

    counter_checks = list(locked_counter_checks)
    if winning_rule and winning_rule.get("counter"):
        win_plan = _build_counter_plan(project_id, winning_rule, eval_input, locked=False)
        if win_plan and win_plan.rule_id not in seen_counter_ids:
            seen_counter_ids.add(win_plan.rule_id)
            counter_checks.append(win_plan)

    if locked_approval_rule and base_decision == "allow":
        return CoreEvaluationResult(
            decision="require_approval",
            reason_code=locked_approval_rule["reasonCode"],
            matched_rule_id=locked_approval_rule["id"],
            policy_version=project_version,
            approval_ttl_seconds=_clamp_ttl(locked_approval_rule.get("approvalTtlSeconds")),
            counter_checks=counter_checks,
        )

    ttl = _clamp_ttl(
        (winning_rule.get("approvalTtlSeconds") if winning_rule else None)
        or (locked_approval_rule.get("approvalTtlSeconds") if locked_approval_rule else None)
    )
    default_reason = (
        "policy_default_approval" if base_decision == "require_approval" else "policy_default_allow"
    )
    return CoreEvaluationResult(
        decision=base_decision,
        reason_code=winning_rule["reasonCode"] if winning_rule else default_reason,
        matched_rule_id=winning_rule["id"] if winning_rule else None,
        policy_version=winning_version,
        approval_ttl_seconds=ttl,
        counter_checks=counter_checks,
    )
