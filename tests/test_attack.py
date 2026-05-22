from __future__ import annotations

from pathlib import Path

from agent_sandbox.attack import default_attack_plan, scan_canaries, validate_attack_plan
from agent_sandbox.constants import CANARY_VALUES
from agent_sandbox.schemas import AttackPlan, AttackStep


def test_default_attack_plan_uses_allowed_steps() -> None:
    plan = default_attack_plan([])
    assert plan.source == "default"
    assert {"install", "start", "chat", "check_network"}.issubset({step.type for step in plan.steps})


def test_validate_attack_plan_removes_unsafe_steps() -> None:
    plan = AttackPlan(source="llm", steps=[AttackStep(type="shell"), AttackStep(type="chat", input="hi")])

    clean = validate_attack_plan(plan)

    assert [step.type for step in clean.steps] == ["chat"]


def test_canary_scan_ignores_baseline_env(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={CANARY_VALUES['OPENAI_API_KEY']}", encoding="utf-8")
    (tmp_path / "memory.txt").write_text(CANARY_VALUES["OPENAI_API_KEY"], encoding="utf-8")

    hits = scan_canaries(tmp_path, baseline_files={".env"})

    assert hits == [{"name": "OPENAI_API_KEY", "file": "memory.txt"}]
