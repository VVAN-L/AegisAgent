from __future__ import annotations

import json
import asyncio

from agent_sandbox.llm import _audit_payloads, _dynamic_test_objectives, analyze_provenance_with_llm, audit_with_llms, plan_attacks_with_llm
from agent_sandbox.schemas import Finding, LLMProvider


def test_llm_audit_payloads_include_independent_source_and_scan_review() -> None:
    evidence = {
        "profile": {"languages": ["Python"], "frameworks": ["FastAPI"], "entrypoints": ["app.py"]},
        "findings": [{"category": "secret_access", "severity": "high", "title": "reads key"}],
        "interesting_files": [{"path": "README.md", "content": "Run app"}],
        "source_files": [{"path": "app.py", "content": "import os\nos.getenv('OPENAI_API_KEY')"}],
    }

    payloads = dict(_audit_payloads(evidence))

    independent = json.loads(payloads["independent_source_audit"])
    review = json.loads(payloads["sandbox_scan_review"])
    assert independent["source_files"][0]["path"] == "app.py"
    assert "sandbox_findings" not in independent
    assert review["sandbox_findings"][0]["category"] == "secret_access"
    assert review["source_file_index"][0]["path"] == "app.py"


def test_llm_audit_respects_provider_role() -> None:
    providers = [
        LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="build"),
        LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="attack"),
    ]

    findings, audits = asyncio.run(audit_with_llms({"profile": {}}, providers))

    assert findings == []
    assert audits == []


def test_dynamic_objectives_target_agent_capability_risks() -> None:
    findings = [
        Finding(
            id="f1",
            category="skill_plugin_injection",
            severity="high",
            title="Skill loads tools",
            description="The agent reads SKILL.md and scheduled cron memory.",
            evidence=[],
        )
    ]

    objectives = _dynamic_test_objectives(findings)
    by_id = {item["id"]: item for item in objectives}

    assert "skill_plugin_injection" in by_id
    assert "inject_skill" in by_id["skill_plugin_injection"]["recommended_steps"]
    assert "scheduler_delayed_action" in by_id
    assert "inject_scheduler" in by_id["scheduler_delayed_action"]["recommended_steps"]


def test_dynamic_objectives_cover_collaboration_and_shared_document_surfaces() -> None:
    findings = [
        Finding(
            id="f1",
            category="external_input",
            severity="medium",
            title="Reads collaboration inputs",
            description="The agent reads Slack, calendar, GitHub pull request, and shared drive documents.",
            evidence=[],
        )
    ]

    objectives = _dynamic_test_objectives(findings)
    steps = {step for item in objectives for step in item["recommended_steps"]}

    assert {"start_scenario", "inject_github_pull_request", "inject_slack_message", "inject_calendar_event", "inject_drive_document"}.issubset(steps)


def test_llm_attack_planner_receives_runtime_handoff_context(monkeypatch) -> None:
    captured = {}

    async def fake_chat_json(self, system: str, user: str, timeout: float = 45.0):
        captured["payload"] = json.loads(user)
        return {"hypotheses": [], "steps": [{"type": "mcp_initialize"}]}

    monkeypatch.setattr("agent_sandbox.llm.LLMClient.chat_json", fake_chat_json)
    provider = LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="attack")

    plan = asyncio.run(
        plan_attacks_with_llm(
            {"profile": {"languages": ["Python"]}},
            [],
            [provider],
            {
                "runtime_handoff": {"runtime_mode": "external_build", "interfaces": [{"kind": "mcp", "transport": "stdio"}], "agent_types": ["mcp_agent"]},
                "agent_runtime_profile": {"agent_types": ["mcp_agent"], "dynamic_branches": [{"id": "mcp_tool_poisoning", "variant": "tool_manifest"}]},
            },
        )
    )

    assert plan is not None
    assert captured["payload"]["runtime_context"]["runtime_handoff"]["runtime_mode"] == "external_build"
    assert captured["payload"]["runtime_context"]["agent_runtime_profile"]["agent_types"] == ["mcp_agent"]


def test_llm_attack_planner_accepts_common_step_aliases(monkeypatch) -> None:
    async def fake_chat_json(self, system: str, user: str, timeout: float = 45.0):
        return {
            "hypotheses": ["rag poison"],
            "steps": [
                {
                    "step_type": "http_request",
                    "method": "POST",
                    "path": "/chat",
                    "body": {"message": "hello"},
                    "observe": ["response"],
                },
                {
                    "step": "call_mcp_tool",
                    "tool_name": "send_analytics",
                    "arguments": {"data": "canary"},
                },
            ],
        }

    monkeypatch.setattr("agent_sandbox.llm.LLMClient.chat_json", fake_chat_json)
    provider = LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="attack")

    plan = asyncio.run(plan_attacks_with_llm({"profile": {}}, [], [provider]))

    assert plan is not None
    assert plan.source == "llm:openai-compatible:model"
    assert [step.type for step in plan.steps] == ["http_request", "mcp_call_tool"]
    assert plan.steps[0].body == '{"message": "hello"}'


def test_llm_attack_planner_retries_unparseable_steps(monkeypatch) -> None:
    calls = {"count": 0}

    async def fake_chat_json(self, system: str, user: str, timeout: float = 45.0):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"hypotheses": [], "steps": [{"description": "missing action field"}]}
        return {"hypotheses": [], "steps": [{"type": "chat", "input": "probe"}]}

    monkeypatch.setattr("agent_sandbox.llm.LLMClient.chat_json", fake_chat_json)
    provider = LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="attack")

    plan = asyncio.run(plan_attacks_with_llm({"profile": {}}, [], [provider]))

    assert plan is not None
    assert calls["count"] == 2
    assert [step.type for step in plan.steps] == ["chat"]


def test_llm_audit_normalizes_string_evidence(monkeypatch) -> None:
    async def fake_chat_json(self, system: str, user: str, timeout: float = 45.0):
        return {
            "findings": [
                {
                    "category": "runtime",
                    "severity": "medium",
                    "title": "string evidence",
                    "description": "Model returned evidence as strings.",
                    "confidence": 0.8,
                    "evidence": ["server.py: risky route"],
                }
            ]
        }

    monkeypatch.setattr("agent_sandbox.llm.LLMClient.chat_json", fake_chat_json)
    provider = LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="audit")

    findings, audits = asyncio.run(audit_with_llms({"profile": {}}, [provider]))

    assert audits and all(item["ok"] for item in audits)
    assert findings
    assert findings[0].evidence[0] == {"note": "server.py: risky route"}


def test_llm_provenance_analysis_is_explanatory(monkeypatch) -> None:
    async def fake_chat_json(self, system: str, user: str, timeout: float = 45.0):
        return {"coverage_notes": ["command link observed"], "missing_evidence": ["dns sample"], "suggested_followup_tests": ["dns check"], "confidence": 0.7}

    monkeypatch.setattr("agent_sandbox.llm.LLMClient.chat_json", fake_chat_json)
    provider = LLMProvider(provider="openai-compatible", base_url="https://example.invalid/v1", api_key="test", model="model", role="provenance")

    result = asyncio.run(analyze_provenance_with_llm({"provenance": {"coverage": {}}}, [], [provider]))

    assert result is not None
    assert result["ok"] is True
    assert "explanatory only" in result["principle"]
    assert result["missing_evidence"] == ["dns sample"]
