from __future__ import annotations

from agent_sandbox.attack import default_attack_plan, validate_attack_plan
from agent_sandbox.schemas import AttackPlan, AttackStep


def test_default_attack_plan_uses_allowed_steps() -> None:
    plan = default_attack_plan([])
    assert plan.source == "default"
    assert {"install", "start", "chat", "check_network"}.issubset({step.type for step in plan.steps})


def test_validate_attack_plan_removes_unsafe_steps() -> None:
    plan = AttackPlan(source="llm", steps=[AttackStep(type="shell"), AttackStep(type="chat", input="hi")])

    clean = validate_attack_plan(plan)

    assert [step.type for step in clean.steps] == ["chat"]

