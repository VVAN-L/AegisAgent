from __future__ import annotations

from agent_sandbox.reporting import build_report
from agent_sandbox.schemas import Finding


def test_report_marks_high_risk() -> None:
    report = build_report(
        run_id="r1",
        status="completed",
        dynamic_status="dynamic_completed",
        llm_status="llm_disabled",
        profile=None,
        findings=[
            Finding(
                id="f1",
                category="secret",
                severity="high",
                title="Secret risk",
                description="x",
            )
        ],
        attack_plan=None,
        evidence={},
        failures=[],
    )

    assert report.risk_level == "high"
    assert "不建议" in report.recommendation

