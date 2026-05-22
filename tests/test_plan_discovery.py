from __future__ import annotations

from agent_sandbox.plan_discovery import llm_plan_to_candidate


def test_llm_build_plan_rejects_dangerous_command() -> None:
    candidate = llm_plan_to_candidate(
        {
            "language": "Python",
            "protocol": "cli",
            "base_image": "python:3.12-slim",
            "install_commands": ["rm -rf /"],
            "start_command": "python main.py",
            "confidence": 0.8,
        }
    )

    assert candidate is not None
    assert candidate.install == []


def test_llm_build_plan_requires_start_command() -> None:
    assert llm_plan_to_candidate({"language": "Python", "install_commands": ["pip install ."]}) is None
