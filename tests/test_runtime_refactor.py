from __future__ import annotations

import shutil
from pathlib import Path

from agent_sandbox.dependency_scanner import DependencyScanner
from agent_sandbox.hardware import detect_hardware_requirements
from agent_sandbox.launch_providers import select_launch_provider
from agent_sandbox.readiness import readiness_from_launch
from agent_sandbox.reporting import build_report
from agent_sandbox.runtime_composition import sanitize_user_compose
from agent_sandbox.runtime_detection import FrameworkTemplateRegistry, runtime_spec_from_profile
from agent_sandbox.adapters import AdapterCandidate
from agent_sandbox.schemas import AttackPlan, ProjectProfile, RuntimeSpec
from agent_sandbox import sandbox
from agent_sandbox import launch_runtime
from agent_sandbox.static_scan import scan_project


def test_runtime_spec_schema_accepts_project_image_pipeline_fields() -> None:
    spec = RuntimeSpec(
        languages=["Python"],
        frameworks=["LangChain/LangGraph"],
        package_managers=["uv"],
        agent_types=["rag"],
        primary_framework="LangChain/LangGraph",
        build_backend="nixpacks",
        start_command="python main.py",
        protocol="cli",
        env_keys=["OPENAI_API_KEY"],
        business_probes=[{"protocol": "cli", "input": "hello"}],
        dynamic_branch_hints=["rag_poisoning"],
        provenance_focus=["retrieval"],
        confidence=0.8,
    )

    assert spec.build_backend == "nixpacks"
    assert spec.primary_framework == "LangChain/LangGraph"
    assert spec.business_probes[0]["protocol"] == "cli"


def test_runtime_detector_prefers_framework_template_over_generic_language(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("langchain\nlanggraph\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("from langchain_core.tools import tool\nprint('agent')\n", encoding="utf-8")
    profile, _findings, _evidence = scan_project(tmp_path)

    spec = RuntimeSpec(**profile.runtime_spec)

    assert spec.primary_framework == "LangChain/LangGraph"
    assert "rag_poisoning" in spec.dynamic_branch_hints
    assert profile.selected_adapter is not None
    assert profile.selected_adapter["language"] == "Python"


def test_runtime_detector_does_not_pin_sandbox_yaml_to_internal_by_default(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AGENT_SANDBOX_ENABLE_BUILD_BACKENDS", "1")
    monkeypatch.setattr("agent_sandbox.runtime_detection.tool_available", lambda name: name == "nixpacks")
    (tmp_path / "package.json").write_text('{"scripts":{"start":"node index.js"},"dependencies":{}}', encoding="utf-8")
    (tmp_path / "index.js").write_text("console.log('ready')\n", encoding="utf-8")
    (tmp_path / "sandbox.yaml").write_text(
        "language: Node.js\nprotocol: cli\nimage: aegisagent-node:22-bookworm\nstart: npm start\n",
        encoding="utf-8",
    )

    profile, _findings, _evidence = scan_project(tmp_path)
    spec = RuntimeSpec(**profile.runtime_spec)

    assert profile.selected_adapter is not None
    assert profile.selected_adapter["kind"] == "sandbox_yaml"
    assert spec.build_backend == "nixpacks"


def test_runtime_detector_repairs_missing_llm_monorepo_entrypoint(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AGENT_SANDBOX_ENABLE_BUILD_BACKENDS", "1")
    monkeypatch.setattr("agent_sandbox.runtime_detection.tool_available", lambda name: name == "nixpacks")
    (tmp_path / "package.json").write_text(
        '{"name":"repo","packageManager":"pnpm@8.10.5","workspaces":["examples/*"]}',
        encoding="utf-8",
    )
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
    example = tmp_path / "examples" / "with-a2a-server"
    (example / "src").mkdir(parents=True)
    (example / "package.json").write_text(
        '{"name":"voltagent-example-with-a2a-server","scripts":{"build":"tsc","dev":"tsx watch ./src","start":"node dist/index.js"}}',
        encoding="utf-8",
    )
    (example / ".env.example").write_text("OPENAI_API_KEY=test\n", encoding="utf-8")
    (example / "src" / "index.ts").write_text("server({ port: 3141 })\n", encoding="utf-8")
    profile = ProjectProfile(
        root_name="repo",
        languages=["Node.js"],
        frameworks=["Express"],
        protocol_candidates=["http"],
        selected_adapter={
            "name": "Express HTTP Server",
            "kind": "llm_plan",
            "language": "Node.js",
            "framework": "Express",
            "protocol": "http",
            "image": "node:18-bookworm",
            "install": ["npm install"],
            "start": "node examples/with-a2a-server/server.js",
            "port": 3000,
            "confidence": 0.85,
        },
        adapter_matches=[],
    )

    spec = runtime_spec_from_profile(tmp_path, profile, {})

    assert spec.start_command == "if [ ! -f examples/with-a2a-server/.env ] && [ -f examples/with-a2a-server/.env.example ]; then cp examples/with-a2a-server/.env.example examples/with-a2a-server/.env; fi; pnpm --filter voltagent-example-with-a2a-server run dev"
    assert spec.ports == [3141]
    assert spec.build_inputs["adapter"]["install"] == ["corepack enable", "pnpm install --frozen-lockfile"]
    assert spec.build_inputs["adapter"]["build"] == ["pnpm --filter voltagent-example-with-a2a-server... run build"]


def test_framework_template_registry_matches_mcp_server(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies":{"@modelcontextprotocol/sdk":"latest"},"bin":"index.js"}', encoding="utf-8")
    (tmp_path / "index.js").write_text("console.log('tools/list')\n", encoding="utf-8")
    profile = ProjectProfile(root_name="mcp", languages=["Node.js"], frameworks=["MCP"], protocol_candidates=["mcp"])

    matches = FrameworkTemplateRegistry().best_matches(tmp_path, profile)

    assert matches
    assert matches[0][0].name == "MCP Server"


def test_compose_sanitization_rejects_privileged_host_network_and_socket(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        """
services:
  redis:
    image: redis:7
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "6379:6379"
""",
        encoding="utf-8",
    )

    result = sanitize_user_compose(tmp_path)

    assert result["status"] == "unsafe"
    reasons = {item["reason"] for item in result["warnings"]}
    assert "privileged containers are forbidden" in reasons
    assert "host networking is forbidden" in reasons
    assert "Docker socket mount is forbidden" in reasons
    assert result["service_requirements"][0]["name"] == "redis"


def test_hardware_detector_defaults_to_cpu_and_warns_for_cuda(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    (tmp_path / "requirements.txt").write_text("torch\n", encoding="utf-8")

    hardware = detect_hardware_requirements(tmp_path)

    assert hardware["status"] == "detected_warning"
    assert hardware["mode_level"] == 1
    assert hardware["policy"]["gpu_requires_explicit_mode"] is True


def test_readiness_result_maps_health_only_to_l4_not_found() -> None:
    readiness = readiness_from_launch({"ready": True, "readiness_stage": "health_only", "probe": {"ok": True}, "discovered_interfaces": []}, "http")

    assert readiness.process_status == "ok"
    assert readiness.protocol_status == "ok"
    assert readiness.business_status == "not_found"
    assert readiness.failed_level == "L4"


def test_dependency_scanner_records_unavailable_tools(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("agent_sandbox.dependency_scanner.resolve_executable", lambda _name: None)

    profile = DependencyScanner().scan(tmp_path)

    assert profile.status == "scanner_unavailable"
    assert profile.scanners["syft"]["status"] == "scanner_unavailable"
    assert profile.scanners["trivy"]["status"] == "scanner_unavailable"


def test_report_exposes_runtime_refactor_fields() -> None:
    profile = ProjectProfile(
        root_name="demo",
        languages=["Python"],
        frameworks=["LangChain/LangGraph"],
        runtime_spec=RuntimeSpec(languages=["Python"], primary_framework="LangChain/LangGraph", build_backend="internal").model_dump(),
        dependency_profile={"status": "scanner_unavailable"},
        service_requirements=[{"name": "redis", "kind": "cache"}],
        hardware={"status": "cpu_default"},
    )
    launch = {
        "protocol": "http",
        "ready": True,
        "readiness_stage": "business_interface_reached",
        "business_interface_reached": True,
        "selected_interface": {"path": "/chat"},
        "discovered_interfaces": [{"path": "/chat"}],
        "probe": {"ok": True},
    }

    report = build_report("run", "completed", "dynamic_completed", "llm_disabled", profile, [], AttackPlan(source="test"), {"launch": launch}, [])

    assert report.adaptation["runtime_spec"]["primary_framework"] == "LangChain/LangGraph"
    assert report.adaptation["readiness"]["business_status"] == "ok"
    assert report.launch["readiness_stage"] == "business_interface_reached"
    assert report.hardware["status"] == "cpu_default"


def test_launch_provider_is_direct_startup_entry(monkeypatch, tmp_path: Path) -> None:
    adapter = AdapterCandidate(
        name="runtime-spec-cli",
        kind="runtime_spec",
        language="Python",
        framework=None,
        protocol="cli",
        image="aegisagent-python:3.12-bookworm",
        start="python main.py",
    )
    calls = []

    def fake_run_once(root, adapter_arg, input_text, runtime_env, runtime_network, memory=None):
        calls.append((root, adapter_arg, input_text, runtime_env, runtime_network, memory))
        return {"step": "start", "adapter": adapter_arg.name, "returncode": 0, "stdout": "ok", "stderr": ""}

    monkeypatch.setattr(launch_runtime, "run_once", fake_run_once)
    monkeypatch.setattr(launch_runtime, "fake_env_observed_model_call", lambda _root: False)

    provider = select_launch_provider("cli")
    result = provider.launch(tmp_path, adapter, AttackPlan(source="test", steps=[]), "none", {})

    assert result.status == "dynamic_failed"
    assert calls == []

    result = provider.launch(tmp_path, adapter, AttackPlan(source="test", steps=[{"type": "start", "input": "hello"}]), "none", {})

    assert result.status == "dynamic_completed"
    assert calls[0][2] == "hello"
