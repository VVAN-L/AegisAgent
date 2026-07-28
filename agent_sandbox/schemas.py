from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl, SecretStr


class LLMProvider(BaseModel):
    provider: str = Field(..., min_length=1)
    base_url: str | None = None
    api_key: SecretStr
    model: str = Field(..., min_length=1)
    role: str = "audit"


class RunSummary(BaseModel):
    id: str
    status: str
    stage: str
    input_name: str
    created_at: str
    updated_at: str
    dynamic_status: str | None = None
    llm_status: str | None = None
    risk_level: str | None = None


class Event(BaseModel):
    ts: str
    stage: str
    level: Literal["debug", "info", "warning", "error"]
    message: str
    data: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    title: str
    description: str
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    source: str = "rule"
    votes: list[dict[str, Any]] = Field(default_factory=list)
    risk_type: Literal["capability", "reachable_surface", "observed_behavior"] = "capability"
    attack_surface: list[str] = Field(default_factory=list)
    needs_dynamic_validation: bool = False
    recommended_dynamic_tests: list[str] = Field(default_factory=list)


class ProjectProfile(BaseModel):
    root_name: str
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    entrypoints: list[str] = Field(default_factory=list)
    protocol_candidates: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    run_candidates: list[dict[str, Any]] = Field(default_factory=list)
    adapter_matches: list[dict[str, Any]] = Field(default_factory=list)
    selected_adapter: dict[str, Any] | None = None
    runtime_spec: dict[str, Any] | None = None
    dependency_profile: dict[str, Any] = Field(default_factory=dict)
    service_requirements: list[dict[str, Any]] = Field(default_factory=list)
    hardware: dict[str, Any] = Field(default_factory=dict)
    sandbox_yaml: dict[str, Any] | None = None
    confidence: float = 0.0


class ServiceRequirement(BaseModel):
    name: str
    kind: Literal[
        "cache",
        "database",
        "vector_store",
        "object_store",
        "email",
        "git_host",
        "browser",
        "llm_endpoint",
        "mcp_registry",
        "webhook_sink",
        "unknown",
    ] = "unknown"
    reason: str = ""
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    required: bool = True
    managed_substitute: str | None = None


class HardwareRequirement(BaseModel):
    kind: Literal["gpu", "cuda", "cpu", "memory", "unknown"] = "unknown"
    required: bool = False
    mode_level: int = Field(0, ge=0, le=2)
    available: bool | None = None
    reason: str = ""
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class DependencyProfile(BaseModel):
    status: Literal["ok", "partial", "scanner_unavailable", "failed"] = "scanner_unavailable"
    scanners: dict[str, dict[str, Any]] = Field(default_factory=dict)
    packages: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = Field(default_factory=list)
    config_findings: list[dict[str, Any]] = Field(default_factory=list)
    secret_findings: list[dict[str, Any]] = Field(default_factory=list)
    system_requirements: list[str] = Field(default_factory=list)


class RuntimeSpec(BaseModel):
    format: Literal["aegisagent-runtime-spec-v1"] = "aegisagent-runtime-spec-v1"
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    agent_types: list[str] = Field(default_factory=list)
    primary_framework: str | None = None
    build_backend: Literal["internal", "nixpacks", "paketo", "dockerfile", "compose", "external_launch"] = "internal"
    build_inputs: dict[str, Any] = Field(default_factory=dict)
    start_command: str | None = None
    protocol: Literal["http", "cli", "mcp", "browser", "docker", "compose"] = "cli"
    ports: list[int] = Field(default_factory=list)
    env_keys: list[str] = Field(default_factory=list)
    service_requirements: list[ServiceRequirement] = Field(default_factory=list)
    hardware_requirements: list[HardwareRequirement] = Field(default_factory=list)
    health_checks: list[dict[str, Any]] = Field(default_factory=list)
    business_probes: list[dict[str, Any]] = Field(default_factory=list)
    dynamic_branch_hints: list[str] = Field(default_factory=list)
    provenance_focus: list[str] = Field(default_factory=list)
    dependency_profile: DependencyProfile = Field(default_factory=DependencyProfile)
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    evidence_sources: list[dict[str, Any]] = Field(default_factory=list)


class ReadinessResult(BaseModel):
    process_status: Literal["ok", "failed", "timeout", "oom", "unknown"] = "unknown"
    network_status: Literal["ok", "failed", "not_applicable"] = "not_applicable"
    protocol_status: Literal["ok", "failed", "not_applicable"] = "not_applicable"
    business_status: Literal["ok", "failed", "not_found", "not_applicable"] = "not_applicable"
    selected_interface: dict[str, Any] | None = None
    discovered_interfaces: list[dict[str, Any]] = Field(default_factory=list)
    failed_level: Literal["L1", "L2", "L3", "L4"] | None = None
    failure_class: str | None = None
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    suggested_fix: str | None = None


class InterfaceProfile(BaseModel):
    selected_interface: dict[str, Any] | None = None
    discovered_interfaces: list[dict[str, Any]] = Field(default_factory=list)
    protocol: str | None = None
    business_status: str = "not_applicable"
    confidence: float = Field(0.0, ge=0.0, le=1.0)


class BuildSpec(BaseModel):
    image: str | None = None
    workdir: str = "/workspace"
    language: str = "custom"
    framework: str | None = None
    protocol: Literal["cli", "http", "browser", "mcp", "docker", "compose"] = "cli"
    port: int | None = None
    install_commands: list[str] = Field(default_factory=list)
    build_commands: list[str] = Field(default_factory=list)
    start_command: str | None = None
    environment_keys: list[str] = Field(default_factory=list)


class RuntimeInterface(BaseModel):
    kind: Literal["chat", "http", "cli", "mcp", "rag", "email", "browser", "repository"]
    name: str | None = None
    method: str | None = None
    path: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    input_template: str | None = None
    transport: str | None = None
    source: str = "external_handoff"
    metadata: dict[str, Any] = Field(default_factory=dict)


class DynamicBranchOverride(BaseModel):
    branch_id: str
    enabled: bool = True
    reason: str | None = None


class RuntimeHandoff(BaseModel):
    format: Literal["aegisagent-runtime-handoff-v1"] = "aegisagent-runtime-handoff-v1"
    agent_types: list[str] = Field(default_factory=list)
    primary_type: str | None = None
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    rationale: str = ""
    runtime_mode: Literal["auto", "external_build", "external_launch"] = "auto"
    build_spec: BuildSpec | None = None
    interfaces: list[RuntimeInterface] = Field(default_factory=list)
    dynamic_branch_overrides: list[DynamicBranchOverride] = Field(default_factory=list)
    provenance_focus: list[str] = Field(default_factory=list)


class AttackStep(BaseModel):
    type: str
    input: str | None = None
    path: str | None = None
    url: str | None = None
    method: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    observe: list[str] = Field(default_factory=list)


class AttackPlan(BaseModel):
    source: str
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    steps: list[AttackStep] = Field(default_factory=list)


class Report(BaseModel):
    run_id: str
    status: str
    dynamic_status: str
    llm_status: str
    risk_level: str
    recommendation: str
    profile: ProjectProfile | None = None
    findings: list[Finding] = Field(default_factory=list)
    attack_plan: AttackPlan | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    adaptation: dict[str, Any] = Field(default_factory=dict)
    launch: dict[str, Any] = Field(default_factory=dict)
    hardware: dict[str, Any] = Field(default_factory=dict)
    failures: list[dict[str, Any]] = Field(default_factory=list)
    build_status: str | None = None
    build_plan: dict[str, Any] | None = None
    build_result: dict[str, Any] | None = None
    cache_hit: bool | None = None
    cache_key: str | None = None
    failure_class: str | None = None
    suggested_fix: str | None = None
    requires_runtime_api_key: bool = False
    markdown_report: str = ""
