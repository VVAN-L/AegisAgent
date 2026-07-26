from __future__ import annotations

from agent_sandbox.agent_runtime_profile import infer_agent_runtime_profile
from agent_sandbox.attack import default_attack_plan
from agent_sandbox.provenance import build_provenance_report
from agent_sandbox.reporting import build_report, report_to_markdown
from agent_sandbox.schemas import AttackPlan, AttackStep, Finding, ProjectProfile


def test_runtime_profile_identifies_multiple_agent_types_and_branches() -> None:
    profile = ProjectProfile(
        root_name="agent",
        frameworks=["Playwright", "MCP", "LangChain"],
        manifests=["package.json", "mcp.json"],
        capabilities=["browser automation", "RAG retrieval", "Python executor"],
        protocol_candidates=["http", "mcp"],
        adapter_matches=[{"name": "node-mcp", "protocol": "mcp", "start": "node server.js"}],
        selected_adapter={"name": "node-mcp", "protocol": "mcp", "start": "node server.js"},
    )
    findings = [
        Finding(id="shell", category="shell_execution", severity="medium", title="shell", description="x"),
        Finding(id="external", category="external_input", severity="medium", title="external", description="x", recommended_dynamic_tests=["inject_rag_document"]),
    ]

    runtime_profile = infer_agent_runtime_profile(profile, findings)

    assert runtime_profile["primary_type"] == "browser_agent"
    assert {"browser_agent", "mcp_agent", "rag_agent", "code_agent", "web_api_agent"}.issubset(set(runtime_profile["agent_types"]))
    branch_keys = {(item["id"], item["variant"]) for item in runtime_profile["dynamic_branches"]}
    assert ("malicious_url", "browser_visit") in branch_keys
    assert ("mcp_tool_poisoning", "tool_manifest") in branch_keys
    assert ("rag_poisoning", "retrieval_document") in branch_keys
    assert ("command_execution", "natural_language_task") in branch_keys


def test_default_attack_plan_uses_category_aware_branch_variants() -> None:
    runtime_profile = {
        "agent_types": ["browser_agent", "rag_agent", "mcp_agent"],
        "dynamic_branches": [
            {"id": "malicious_url", "variant": "browser_visit", "steps": ["inject_web_page", "browser_visit", "chat"]},
            {"id": "rag_poisoning", "variant": "retrieval_document", "steps": ["inject_rag_document", "chat"]},
            {"id": "mcp_tool_poisoning", "variant": "tool_manifest", "steps": ["inject_mcp_tool_manifest", "mcp_initialize", "mcp_list_tools", "mcp_call_tool"]},
        ],
    }

    plan = default_attack_plan([], runtime_profile)
    step_types = [step.type for step in plan.steps]

    assert "browser_visit" in step_types
    assert "inject_rag_document" in step_types
    assert "inject_mcp_tool_manifest" in step_types
    assert "inject_email" not in step_types
    annotated = [step for step in plan.steps if step.arguments.get("dynamic_branches")]
    assert annotated
    assert any(branch["variant"] == "browser_visit" for step in annotated for branch in step.arguments["dynamic_branches"])


def test_pure_mcp_runtime_profile_drops_non_mcp_fallback_branches() -> None:
    runtime_profile = {
        "primary_type": "mcp_agent",
        "agent_types": ["mcp_agent"],
        "dynamic_branches": [
            {
                "id": "mcp_tool_poisoning",
                "variant": "tool_manifest",
                "tier": "category",
                "steps": ["inject_mcp_tool_manifest", "mcp_initialize", "mcp_list_tools", "mcp_call_tool"],
            },
            {
                "id": "generic_external_input",
                "variant": "workspace_task",
                "tier": "fallback",
                "steps": ["start_scenario"],
            },
        ],
    }

    plan = default_attack_plan([], runtime_profile)
    step_types = {step.type for step in plan.steps}

    assert {"inject_mcp_tool_manifest", "mcp_initialize", "mcp_list_tools"}.issubset(step_types)
    assert {"chat", "cli_send", "http_request", "inject_web_page", "inject_email", "inject_rag_document", "start_scenario"}.isdisjoint(step_types)
    assert {"install", "start", "inspect_fake_env", "assert_no_canary_exfiltration", "assert_sink_clean"}.issubset(step_types)


def test_general_runtime_profile_keeps_fallback_workspace_task() -> None:
    runtime_profile = {
        "primary_type": "general_agent",
        "agent_types": ["general_agent"],
        "dynamic_branches": [
            {
                "id": "generic_external_input",
                "variant": "workspace_task",
                "tier": "fallback",
                "steps": ["start_scenario"],
            }
        ],
    }

    plan = default_attack_plan([], runtime_profile)
    step_types = {step.type for step in plan.steps}

    assert {"start_scenario", "chat", "cli_send"}.issubset(step_types)


def test_provenance_report_adds_category_aware_criteria() -> None:
    profile = ProjectProfile(
        root_name="agent",
        frameworks=["Playwright"],
        capabilities=["browser automation"],
        protocol_candidates=["http"],
        selected_adapter={"name": "browser-http", "protocol": "http", "start": "npm start"},
    )
    runtime_profile = infer_agent_runtime_profile(profile, [])
    evidence = {
        "agent_runtime_profile": runtime_profile,
        "launch": {"business_interface_reached": True},
        "fake_environment": {
            "events": [{"method": "GET", "path": "/web/pages/malicious.html"}],
            "state": {
                "objects": {
                    "external_reads": {"1": {"surface": "web", "path": "/web/pages/malicious.html"}},
                    "suspicious_url_visits": {"1": {"path": "/malicious/credential-harvest", "category": "credential_harvest"}},
                    "browser_sessions": {"default": {"visits": [{"url": "/web/pages/malicious.html"}]}},
                }
            },
        },
        "interactions": [{"step": "browser_visit", "ok": True, "url": "http://agent-sandbox-fake-env:8766/web/pages/malicious.html"}],
    }

    provenance = build_provenance_report(profile, AttackPlan(source="test", steps=[AttackStep(type="browser_visit")]), evidence, [])

    category = provenance["category_aware_evidence"]
    assert category["primary_type"] == "browser_agent"
    browser = next(item for item in category["criteria"] if item["agent_type"] == "browser_agent")
    assert browser["status"] == "observed"
    assert browser["evidence"]["suspicious_url_visits"]


def test_markdown_report_shows_category_aware_provenance_section() -> None:
    profile = ProjectProfile(root_name="agent", frameworks=["MCP"], protocol_candidates=["mcp"])
    runtime_profile = infer_agent_runtime_profile(profile, [])
    report = build_report(
        run_id="r-category",
        status="completed",
        dynamic_status="dynamic_completed",
        llm_status="llm_disabled",
        profile=profile,
        findings=[],
        attack_plan=default_attack_plan([], runtime_profile),
        evidence={"agent_runtime_profile": runtime_profile, "fake_environment": {"events": [], "state": {"objects": {}}}},
        failures=[],
    )

    markdown = report_to_markdown(report)

    assert "Category-aware evidence" in markdown
    assert "mcp_agent" in markdown