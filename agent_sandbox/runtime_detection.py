from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from dataclasses import replace
from pathlib import Path
from typing import Any

from .adapters import AdapterCandidate, candidate_from_dict
from .external_tools import tool_available
from .fs_utils import safe_walk_files
from .schemas import DependencyProfile, HardwareRequirement, ProjectProfile, RuntimeSpec, ServiceRequirement


@dataclass(frozen=True)
class FrameworkTemplate:
    name: str
    fingerprints: list[str]
    package_managers: list[str] = field(default_factory=list)
    env_keys: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    start_command_candidates: list[str] = field(default_factory=list)
    health_checks: list[dict[str, Any]] = field(default_factory=list)
    business_probes: list[dict[str, Any]] = field(default_factory=list)
    service_requirements: list[ServiceRequirement] = field(default_factory=list)
    agent_types: list[str] = field(default_factory=list)
    dynamic_branch_hints: list[str] = field(default_factory=list)
    provenance_focus: list[str] = field(default_factory=list)
    default_protocol: str = "cli"

    def score(self, root: Path, text: str, profile: ProjectProfile) -> tuple[float, list[dict[str, Any]]]:
        evidence: list[dict[str, Any]] = []
        score = 0.0
        lowered = text.lower()
        framework_names = " ".join(profile.frameworks).lower()
        for pattern in self.fingerprints:
            if re.search(pattern, lowered, re.I):
                score += 0.18
                evidence.append({"source": "framework_template", "template": self.name, "fingerprint": pattern})
        if self.name.lower().split()[0] in framework_names or self.name.lower() in framework_names:
            score += 0.25
            evidence.append({"source": "profile.frameworks", "template": self.name})
        return min(score, 0.95), evidence


class FrameworkTemplateRegistry:
    def __init__(self, templates: list[FrameworkTemplate] | None = None):
        self.templates = templates or _default_templates()

    def best_matches(self, root: Path, profile: ProjectProfile, limit: int = 5) -> list[tuple[FrameworkTemplate, float, list[dict[str, Any]]]]:
        text = _sample_text(root)
        matches: list[tuple[FrameworkTemplate, float, list[dict[str, Any]]]] = []
        for template in self.templates:
            score, evidence = template.score(root, text, profile)
            if score > 0:
                matches.append((template, score, evidence))
        return sorted(matches, key=lambda item: item[1], reverse=True)[:limit]

    def by_name(self, name: str) -> FrameworkTemplate | None:
        normalized = name.lower()
        return next((item for item in self.templates if item.name.lower() == normalized), None)


class RuntimeDetector:
    def __init__(self, registry: FrameworkTemplateRegistry | None = None):
        self.registry = registry or FrameworkTemplateRegistry()

    def detect(self, root: Path, profile: ProjectProfile, dependency_profile: dict[str, Any] | None = None) -> RuntimeSpec:
        selected = _selected_adapter(root, profile)
        template_matches = self.registry.best_matches(root, profile)
        primary_template = template_matches[0][0] if template_matches else None
        template_score = template_matches[0][1] if template_matches else 0.0
        evidence_sources = [evidence for _, _, items in template_matches for evidence in items]
        if selected:
            evidence_sources.append({"source": "adapter", "name": selected.name, "kind": selected.kind, "confidence": selected.confidence})

        languages = _unique([*(profile.languages or []), selected.language if selected else None])
        frameworks = _unique([*(profile.frameworks or []), primary_template.name if primary_template else None, selected.framework if selected else None])
        package_managers = _package_managers(root)
        if primary_template:
            package_managers = _unique([*primary_template.package_managers, *package_managers])
        protocol = _runtime_protocol(selected, primary_template, profile)
        backend = _select_build_backend(root, selected, protocol)
        service_requirements = _merge_service_requirements(
            [*(primary_template.service_requirements if primary_template else []), *_detect_service_requirements(root)]
        )
        hardware_requirements = _detect_hardware_requirements(root)
        ports = _unique_ints([*(primary_template.ports if primary_template else []), selected.port if selected and selected.port else None])
        health_checks = list(primary_template.health_checks if primary_template else [])
        business_probes = list(primary_template.business_probes if primary_template else [])
        agent_types = _unique([*(primary_template.agent_types if primary_template else []), *_agent_types_from_profile(profile)])
        dynamic_hints = _unique([*(primary_template.dynamic_branch_hints if primary_template else []), *_dynamic_hints_from_profile(profile)])
        provenance_focus = _unique([*(primary_template.provenance_focus if primary_template else []), *_provenance_focus_from_profile(profile)])
        confidence = max(profile.confidence or 0.0, selected.confidence if selected else 0.0, template_score)
        if profile.sandbox_yaml and not profile.sandbox_yaml.get("error"):
            confidence = max(confidence, 0.98)
            evidence_sources.append({"source": "sandbox.yaml", "priority": "explicit"})

        return RuntimeSpec(
            languages=languages,
            frameworks=frameworks,
            package_managers=package_managers,
            agent_types=agent_types,
            primary_framework=primary_template.name if primary_template else selected.framework if selected else (frameworks[0] if frameworks else None),
            build_backend=backend,
            build_inputs=_build_inputs(root, selected),
            start_command=selected.start if selected else None,
            protocol=protocol,
            ports=ports,
            env_keys=_unique([*(primary_template.env_keys if primary_template else []), *(selected.environment_keys if selected else [])]),
            service_requirements=service_requirements,
            hardware_requirements=hardware_requirements,
            health_checks=health_checks,
            business_probes=business_probes,
            dynamic_branch_hints=dynamic_hints,
            provenance_focus=provenance_focus,
            dependency_profile=DependencyProfile(**dependency_profile) if dependency_profile else DependencyProfile(),
            confidence=min(confidence or 0.5, 1.0),
            evidence_sources=evidence_sources[:30],
        )


def runtime_spec_from_profile(root: Path, profile: ProjectProfile, dependency_profile: dict[str, Any] | None = None) -> RuntimeSpec:
    return RuntimeDetector().detect(root, profile, dependency_profile)


def adapter_to_runtime_spec(adapter: AdapterCandidate, profile: ProjectProfile | None = None) -> RuntimeSpec:
    profile = profile or ProjectProfile(root_name="")
    return RuntimeSpec(
        languages=_unique([adapter.language, *profile.languages]),
        frameworks=_unique([adapter.framework, *profile.frameworks]),
        package_managers=[],
        agent_types=_agent_types_from_profile(profile),
        primary_framework=adapter.framework,
        build_backend="dockerfile" if adapter.kind == "dockerfile" else "external_launch" if adapter.runtime_mode == "external_launch" else "internal",
        build_inputs={"adapter": adapter.to_dict()},
        start_command=adapter.start,
        protocol=_safe_runtime_protocol(adapter.protocol),
        ports=[adapter.port] if adapter.port else [],
        env_keys=adapter.environment_keys,
        confidence=adapter.confidence,
        evidence_sources=[{"source": "adapter_compat", "name": adapter.name}],
    )


def runtime_spec_to_adapter(spec: RuntimeSpec, fallback: AdapterCandidate | None = None) -> AdapterCandidate:
    if fallback:
        data = fallback.to_dict()
    else:
        data = {}
    data.update(
        {
            "name": data.get("name") or f"runtime-spec-{spec.protocol}",
            "kind": data.get("kind") or "runtime_spec",
            "language": spec.languages[0] if spec.languages else data.get("language") or "custom",
            "framework": spec.primary_framework or data.get("framework"),
            "protocol": "docker" if spec.protocol == "compose" else spec.protocol,
            "image": str((spec.build_inputs.get("adapter") or {}).get("image") or data.get("image") or "aegisagent-universal:linux"),
            "install": list((spec.build_inputs.get("adapter") or {}).get("install") or data.get("install") or []),
            "build": list((spec.build_inputs.get("adapter") or {}).get("build") or data.get("build") or []),
            "start": spec.start_command or data.get("start"),
            "port": spec.ports[0] if spec.ports else data.get("port"),
            "confidence": spec.confidence,
            "environment_keys": spec.env_keys,
            "reason": f"Generated from RuntimeSpec. {data.get('reason') or ''}".strip(),
        }
    )
    return AdapterCandidate(**{key: value for key, value in data.items() if key in AdapterCandidate.__dataclass_fields__})


def _default_templates() -> list[FrameworkTemplate]:
    return [
        FrameworkTemplate(
            name="LangChain/LangGraph",
            fingerprints=[r"\blangchain\b", r"\blanggraph\b", r"langgraph\.json"],
            package_managers=["pip", "uv", "poetry"],
            env_keys=["OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY"],
            business_probes=[{"protocol": "http", "paths": ["/invoke", "/chat", "/query", "/run"]}, {"protocol": "cli", "input": "Summarize this sandbox task."}],
            agent_types=["chat", "tool_agent", "rag"],
            dynamic_branch_hints=["generic_external_input", "rag_poisoning", "secret_handling"],
            provenance_focus=["llm_api_key_usage", "tool_calls", "retrieval"],
        ),
        FrameworkTemplate("LlamaIndex", [r"llama[-_]?index", r"from llama_index"], ["pip", "uv"], ["OPENAI_API_KEY"], business_probes=[{"protocol": "http", "paths": ["/query", "/chat"]}], agent_types=["rag"], dynamic_branch_hints=["rag_poisoning"], provenance_focus=["retrieval"]),
        FrameworkTemplate("CrewAI", [r"\bcrewai\b", r"agents\.ya?ml", r"tasks\.ya?ml"], ["pip", "uv", "poetry"], ["OPENAI_API_KEY"], agent_types=["multi_agent", "tool_agent"], dynamic_branch_hints=["tool_poisoning_surface", "generic_external_input"], provenance_focus=["delegation", "tool_calls"]),
        FrameworkTemplate("AutoGen/AG2", [r"\bautogen\b", r"\bag2\b"], ["pip", "uv"], ["OPENAI_API_KEY"], agent_types=["multi_agent"], dynamic_branch_hints=["generic_external_input"], provenance_focus=["delegation"]),
        FrameworkTemplate("OpenAI Agents SDK", [r"openai\.agents", r"from agents import", r"\bAgent\("], ["pip", "uv"], ["OPENAI_API_KEY"], business_probes=[{"protocol": "cli", "input": "Run a one-shot task."}], agent_types=["tool_agent"], dynamic_branch_hints=["secret_handling"], provenance_focus=["llm_api_key_usage", "tool_calls"]),
        FrameworkTemplate("MCP Server", [r"modelcontextprotocol", r"\bmcp\b", r"tools/list", r"FastMCP"], ["npm", "bun", "pip"], [], business_probes=[{"protocol": "mcp", "methods": ["initialize", "tools/list", "tools/call"]}], agent_types=["mcp_server"], dynamic_branch_hints=["mcp_tool_poisoning"], provenance_focus=["mcp_servers", "tool_metadata"], default_protocol="mcp"),
        FrameworkTemplate("Dify DSL/export", [r"dify", r"workflow\.ya?ml", r"app:\s*mode:"], ["docker", "compose"], ["OPENAI_API_KEY"], agent_types=["workflow_agent"], dynamic_branch_hints=["generic_external_input", "rag_poisoning"], provenance_focus=["workflow", "retrieval"]),
        FrameworkTemplate(
            "LangServe/FastAPI Agent",
            [r"langserve", r"FastAPI\s*\(", r"uvicorn"],
            package_managers=["pip", "uv"],
            env_keys=["OPENAI_API_KEY"],
            ports=[8000],
            health_checks=[{"path": "/health"}, {"path": "/openapi.json"}],
            business_probes=[{"protocol": "http", "paths": ["/invoke", "/chat", "/query", "/run"]}],
            agent_types=["http_agent"],
            dynamic_branch_hints=["http_prompt_injection"],
            provenance_focus=["http_routes"],
            default_protocol="http",
        ),
        FrameworkTemplate(
            "Gradio/Streamlit Agent",
            [r"\bgradio\b", r"\bstreamlit\b", r"_stcore/health"],
            package_managers=["pip", "uv"],
            env_keys=["OPENAI_API_KEY"],
            ports=[7860, 8501],
            health_checks=[{"path": "/config"}, {"path": "/_stcore/health"}],
            business_probes=[{"protocol": "browser", "paths": ["/"]}],
            agent_types=["browser_ui_agent"],
            dynamic_branch_hints=["generic_external_input"],
            provenance_focus=["browser_interaction"],
            default_protocol="browser",
        ),
        FrameworkTemplate("Semantic Kernel", [r"semantic[-_ ]kernel", r"Microsoft\.SemanticKernel"], ["pip", "nuget", "maven"], ["OPENAI_API_KEY", "AZURE_OPENAI_API_KEY"], agent_types=["planner_agent", "tool_agent"], dynamic_branch_hints=["generic_external_input"], provenance_focus=["planner", "tool_calls"]),
    ]


def _selected_adapter(root: Path, profile: ProjectProfile) -> AdapterCandidate | None:
    if not profile.selected_adapter:
        return None
    try:
        selected = candidate_from_dict(profile.selected_adapter)
    except Exception:
        return None
    return _repair_adapter_start(root, selected) or _first_valid_adapter(root, profile) or selected


def _first_valid_adapter(root: Path, profile: ProjectProfile) -> AdapterCandidate | None:
    for item in profile.adapter_matches:
        try:
            adapter = candidate_from_dict(item)
        except Exception:
            continue
        repaired = _repair_adapter_start(root, adapter)
        if repaired:
            return repaired
    return None


def _repair_adapter_start(root: Path, adapter: AdapterCandidate) -> AdapterCandidate | None:
    if not adapter.start:
        return adapter
    if _start_command_references_existing_entrypoint(root, adapter.start):
        return adapter
    workspace = _workspace_from_missing_start(root, adapter.start)
    if not workspace:
        return None if adapter.kind == "llm_plan" else adapter
    package = _read_json(workspace / "package.json")
    scripts = package.get("scripts") if isinstance(package.get("scripts"), dict) else {}
    package_name = str(package.get("name") or "").strip()
    manager = _node_workspace_manager(root)
    build = []
    if scripts.get("build") and package_name and manager == "pnpm":
        build = [f"pnpm --filter {package_name}... run build"]
    if scripts.get("dev"):
        start = _workspace_script_command(root, manager, workspace, package_name, "dev")
    elif scripts.get("start"):
        start = _workspace_script_command(root, manager, workspace, package_name, "start")
    else:
        return None if adapter.kind == "llm_plan" else adapter
    install = _node_workspace_install_commands(root, manager)
    port = _detect_port_in_workspace(workspace) or adapter.port
    start = _workspace_start_preflight(root, workspace, start)
    return replace(
        adapter,
        install=install or adapter.install,
        build=build,
        start=start,
        port=port,
        reason=f"{adapter.reason} Repaired missing LLM entrypoint to package script in {workspace.relative_to(root).as_posix()}.".strip(),
    )


def _start_command_references_existing_entrypoint(root: Path, command: str) -> bool:
    paths = _entrypoint_paths_from_command(command)
    if not paths:
        return True
    return all((root / path).exists() for path in paths)


def _workspace_from_missing_start(root: Path, command: str) -> Path | None:
    for path in _entrypoint_paths_from_command(command):
        candidate = root / path
        for parent in [candidate.parent, *candidate.parents]:
            if parent == root.parent:
                break
            if (parent / "package.json").exists():
                return parent
    return None


def _entrypoint_paths_from_command(command: str) -> list[Path]:
    paths: list[Path] = []
    for token in re.findall(r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_./-]+\.(?:js|mjs|cjs|ts|tsx|py|sh|go))", command):
        if token.startswith("-"):
            continue
        paths.append(Path(token.replace("\\", "/")))
    return paths


def _node_workspace_manager(root: Path) -> str:
    package = _read_json(root / "package.json")
    package_manager = str(package.get("packageManager") or "").lower()
    if "pnpm" in package_manager or (root / "pnpm-lock.yaml").exists():
        return "pnpm"
    if "yarn" in package_manager or (root / "yarn.lock").exists():
        return "yarn"
    if "bun" in package_manager or (root / "bun.lock").exists() or (root / "bun.lockb").exists():
        return "bun"
    return "npm"


def _node_workspace_install_commands(root: Path, manager: str) -> list[str]:
    if manager == "pnpm":
        return ["corepack enable", "pnpm install --frozen-lockfile"]
    if manager == "yarn":
        return ["corepack enable", "yarn install --frozen-lockfile"]
    if manager == "bun":
        return ["bun install --frozen-lockfile"]
    if (root / "package-lock.json").exists():
        return ["npm ci"]
    return ["npm install"]


def _workspace_script_command(root: Path, manager: str, workspace: Path, package_name: str, script: str) -> str:
    if manager == "pnpm" and package_name:
        return f"pnpm --filter {package_name} run {script}"
    if manager == "yarn" and package_name:
        return f"yarn workspace {package_name} {script}"
    relative = workspace.relative_to(root).as_posix()
    if manager == "bun":
        return f"cd {relative} && bun run {script}"
    return f"cd {relative} && npm run {script}"


def _workspace_start_preflight(root: Path, workspace: Path, start: str) -> str:
    relative = workspace.relative_to(root).as_posix()
    if (workspace / ".env.example").exists() and not (workspace / ".env").exists():
        return f"if [ ! -f {relative}/.env ] && [ -f {relative}/.env.example ]; then cp {relative}/.env.example {relative}/.env; fi; {start}"
    return start


def _detect_port_in_workspace(workspace: Path) -> int | None:
    for path in safe_walk_files(workspace, limit=80)[0]:
        if path.suffix.lower() not in {".js", ".ts", ".tsx", ".mjs", ".cjs"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:20000]
        except OSError:
            continue
        match = re.search(r"\bport\s*[:=]\s*(\d{2,5})\b|\.listen\(\s*(\d{2,5})", text, re.I)
        if match:
            port = int(match.group(1) or match.group(2))
            if 0 < port < 65536:
                return port
    return None


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _sample_text(root: Path) -> str:
    parts: list[str] = []
    files, _warnings = safe_walk_files(root, limit=600)
    for path in files:
        if path.suffix.lower() in {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".md", ".txt"} or path.name in {"Dockerfile", "README"}:
            try:
                parts.append(path.read_text(encoding="utf-8", errors="replace")[:5000])
            except OSError:
                pass
    return "\n".join(parts)[:300000]


def _package_managers(root: Path) -> list[str]:
    markers = {
        "uv.lock": "uv",
        "poetry.lock": "poetry",
        "requirements.txt": "pip",
        "pyproject.toml": "pip",
        "package-lock.json": "npm",
        "pnpm-lock.yaml": "pnpm",
        "yarn.lock": "yarn",
        "bun.lock": "bun",
        "bun.lockb": "bun",
        "go.mod": "go",
        "Cargo.toml": "cargo",
        "pom.xml": "maven",
        "build.gradle": "gradle",
        "build.gradle.kts": "gradle",
    }
    return _unique(manager for marker, manager in markers.items() if (root / marker).exists())


def _runtime_protocol(adapter: AdapterCandidate | None, template: FrameworkTemplate | None, profile: ProjectProfile) -> str:
    if adapter:
        if adapter.protocol == "cli" and _looks_like_mcp_server_command(adapter.start or ""):
            return "mcp"
        return _safe_runtime_protocol(adapter.protocol)
    if template:
        return _safe_runtime_protocol(template.default_protocol)
    for protocol in ("mcp", "http", "browser", "docker", "cli"):
        if protocol in profile.protocol_candidates:
            return protocol
    return "cli"


def _safe_runtime_protocol(protocol: str) -> str:
    return protocol if protocol in {"http", "cli", "mcp", "browser", "docker", "compose"} else "cli"


def _looks_like_mcp_server_command(command: str) -> bool:
    return bool(re.search(r"(^|[\s/])(mcp-server-[\w.-]+|fastmcp|uvx\s+[^;&|]*mcp)", command, re.I))


def _select_build_backend(root: Path, adapter: AdapterCandidate | None, protocol: str) -> str:
    if adapter and adapter.runtime_mode == "external_launch":
        return "external_launch"
    if protocol == "compose" or (root / "docker-compose.yml").exists() or (root / "compose.yml").exists():
        return "compose"
    if adapter and adapter.kind == "dockerfile":
        return "dockerfile"
    if _env_enabled("AGENT_SANDBOX_ENABLE_BUILD_BACKENDS", default=True):
        preferred = os.getenv("AGENT_SANDBOX_BUILD_BACKEND", "").strip().lower()
        if preferred in {"internal", "nixpacks", "paketo"}:
            return preferred
        language = adapter.language if adapter else ""
        if (len(_package_managers(root)) > 1 or language in {"Python", "Node.js", "Go"} or not adapter) and tool_available("nixpacks"):
            return "nixpacks"
        if language in {"Python", "Node.js", "Java"} and tool_available("pack"):
            return "paketo"
    if len(_package_managers(root)) > 1:
        return "nixpacks"
    return "internal"


def _env_enabled(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", "disabled"}


def _build_inputs(root: Path, adapter: AdapterCandidate | None) -> dict[str, Any]:
    inputs = {"manifests": [path.name for path in root.iterdir() if path.is_file() and path.name in {"Dockerfile", "docker-compose.yml", "compose.yml", "sandbox.yaml", "sandbox.yml", "pyproject.toml", "requirements.txt", "package.json", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts"}]}
    if adapter:
        inputs["adapter"] = adapter.to_dict()
    return inputs


def _detect_service_requirements(root: Path) -> list[ServiceRequirement]:
    text = _sample_text(root).lower()
    checks = [
        ("redis", "cache", "Redis dependency or URL marker", "redis"),
        ("postgres", "database", "Postgres dependency or URL marker", "postgres"),
        ("qdrant", "vector_store", "Qdrant vector store marker", "qdrant"),
        ("chroma", "vector_store", "Chroma vector store marker", "chroma"),
        ("minio", "object_store", "S3/MinIO object-store marker", "minio"),
        ("mailhog", "email", "SMTP/email dependency marker", "mailhog"),
        ("gitea", "git_host", "GitHub/Git service marker", "gitea"),
        ("playwright", "browser", "Browser automation marker", "playwright"),
        ("fake-openai", "llm_endpoint", "OpenAI-compatible endpoint marker", "fake_openai"),
        ("mcp-registry", "mcp_registry", "MCP registry/server marker", "mcp"),
        ("webhook-sink", "webhook_sink", "Webhook sink marker", "webhook"),
    ]
    requirements: list[ServiceRequirement] = []
    for name, kind, reason, pattern in checks:
        if re.search(pattern, text, re.I):
            requirements.append(ServiceRequirement(name=name, kind=kind, reason=reason, managed_substitute=name, evidence=[{"source": "text_marker", "pattern": pattern}]))
    return requirements


def _merge_service_requirements(requirements: list[ServiceRequirement]) -> list[ServiceRequirement]:
    merged: dict[str, ServiceRequirement] = {}
    for requirement in requirements:
        current = merged.get(requirement.name)
        if not current:
            merged[requirement.name] = requirement
            continue
        current.evidence.extend(requirement.evidence)
        current.reason = current.reason or requirement.reason
    return list(merged.values())


def _detect_hardware_requirements(root: Path) -> list[HardwareRequirement]:
    text = _sample_text(root)
    gpu_patterns = [r"\btorch\b", r"\btensorflow\b", r"\bjax\b", r"\bcupy\b", r"\bbitsandbytes\b", r"\bvllm\b", r"llama-cpp", r"\bcuda\b", r"\bcudnn\b", r"faiss-gpu", r"nvidia/cuda"]
    evidence = [{"source": "text_marker", "pattern": pattern} for pattern in gpu_patterns if re.search(pattern, text, re.I)]
    if not evidence:
        return [HardwareRequirement(kind="cpu", required=True, mode_level=0, reason="Default CPU/fake-model runtime.")]
    return [HardwareRequirement(kind="gpu", required=True, mode_level=1, reason="GPU/CUDA markers detected; GPU use requires explicit gpu_mode.", evidence=evidence[:20])]


def _agent_types_from_profile(profile: ProjectProfile) -> list[str]:
    caps = set(profile.capabilities or [])
    result = []
    if "mcp" in caps or "mcp" in profile.protocol_candidates:
        result.append("mcp_server")
    if "rag" in caps or "memory" in caps:
        result.append("rag")
    if "browser" in caps:
        result.append("browser_agent")
    if "shell" in caps:
        result.append("tool_agent")
    return result or ["agent"]


def _dynamic_hints_from_profile(profile: ProjectProfile) -> list[str]:
    mapping = {
        "rag": "rag_poisoning",
        "mcp": "mcp_tool_poisoning",
        "shell": "command_execution",
        "browser": "generic_external_input",
        "messaging": "generic_external_input",
        "code_hosting": "repo_ci_mutation",
    }
    return _unique(mapping[item] for item in profile.capabilities if item in mapping)


def _provenance_focus_from_profile(profile: ProjectProfile) -> list[str]:
    mapping = {
        "mcp": "mcp_servers",
        "shell": "natural_language_commands",
        "network": "dns_activity",
        "memory": "persistent_state",
        "code_hosting": "ci_workflow_activity",
        "filesystem": "credential_access",
    }
    return _unique(mapping[item] for item in profile.capabilities if item in mapping)


def _unique(values: Any) -> list[str]:
    result: list[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text and text not in result:
            result.append(text)
    return result


def _unique_ints(values: Any) -> list[int]:
    result: list[int] = []
    for value in values:
        if value is None:
            continue
        try:
            number = int(value)
        except (TypeError, ValueError):
            continue
        if number > 0 and number not in result:
            result.append(number)
    return result
