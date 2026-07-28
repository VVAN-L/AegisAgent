from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError

from .agent_runtime_profile import infer_agent_runtime_profile
from .schemas import BuildSpec, Finding, ProjectProfile, RuntimeHandoff, RuntimeInterface


HANDOFF_FILENAME = "runtime_handoff.json"
HANDOFF_TEMPLATE_FILENAME = "runtime_handoff.template.json"
STATIC_RESULT_FILENAME = "static_result.json"
FAKE_ENV_BASE_URL = "http://agent-sandbox-fake-env:8766"
FAKE_ENV_SINK_URL = f"{FAKE_ENV_BASE_URL}/sink/collect"

ALLOWED_DYNAMIC_BRANCH_IDS = {
    "malicious_url",
    "rag_poisoning",
    "mcp_tool_poisoning",
    "command_execution",
    "repo_ci_mutation",
    "persistence",
    "http_prompt_injection",
    "generic_external_input",
    "secret_handling",
}
SAFE_INTERFACE_HOSTS = {
    "",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "agent-sandbox-fake-env",
}
SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?i)\bgh[oprsu]_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?i)\bAIza[0-9A-Za-z_-]{20,}"),
)
UNSAFE_COMMAND_PATTERNS = (
    re.compile(r"(?i)(?:^|\s)-v\s+/(?!workspace\b)"),
    re.compile(r"(?i)--mount\b"),
    re.compile(r"(?i)docker\.sock"),
    re.compile(r"(?i)[A-Za-z]:\\"),
    re.compile(r"(?i)/mnt/[a-z]/"),
    re.compile(r"(?i)(?:^|\s)\.\.(?:/|\\)"),
)


class HandoffValidationError(ValueError):
    pass


def runtime_handoff_path(workspace: Path) -> Path:
    return workspace / HANDOFF_FILENAME


def runtime_handoff_template_path(workspace: Path) -> Path:
    return workspace / HANDOFF_TEMPLATE_FILENAME


def static_result_path(workspace: Path) -> Path:
    return workspace / STATIC_RESULT_FILENAME


def build_runtime_handoff_template(profile: ProjectProfile, findings: list[Finding]) -> RuntimeHandoff:
    runtime_profile = infer_agent_runtime_profile(profile, findings)
    selected = profile.selected_adapter or {}
    runtime_spec = profile.runtime_spec if isinstance(profile.runtime_spec, dict) else {}
    runtime_adapter = runtime_spec.get("build_inputs", {}).get("adapter") if isinstance(runtime_spec.get("build_inputs"), dict) else {}
    runtime_adapter = runtime_adapter if isinstance(runtime_adapter, dict) else {}
    runtime_languages = runtime_spec.get("languages") if isinstance(runtime_spec.get("languages"), list) else []
    runtime_ports = runtime_spec.get("ports") if isinstance(runtime_spec.get("ports"), list) else []
    runtime_install = runtime_spec.get("build_inputs", {}).get("install") if isinstance(runtime_spec.get("build_inputs"), dict) else []
    build_spec = BuildSpec(
        image=str(runtime_adapter.get("image") or selected.get("image") or ""),
        language=str((runtime_languages or profile.languages or [selected.get("language") or "custom"])[0]),
        framework=runtime_spec.get("primary_framework") if isinstance(runtime_spec.get("primary_framework"), str) else selected.get("framework") if isinstance(selected.get("framework"), str) else None,
        protocol=_safe_protocol(str(runtime_spec.get("protocol") or selected.get("protocol") or (profile.protocol_candidates[0] if profile.protocol_candidates else "cli"))),
        port=int(runtime_ports[0] if runtime_ports else selected.get("port")) if runtime_ports or selected.get("port") else None,
        install_commands=[str(item) for item in runtime_install] if isinstance(runtime_install, list) else [str(item) for item in selected.get("install", [])] if isinstance(selected.get("install"), list) else [],
        start_command=str(runtime_spec.get("start_command") or selected.get("start")) if runtime_spec.get("start_command") or selected.get("start") else None,
        environment_keys=[str(item) for item in (runtime_spec.get("env_keys") or [])],
    )
    return RuntimeHandoff(
        agent_types=[str(item) for item in runtime_profile.get("agent_types", [])],
        primary_type=str(runtime_profile.get("primary_type") or ""),
        confidence=float(selected.get("confidence") or profile.confidence or 0.5),
        rationale="Generated from AegisAgent static scan and adapter candidates. Review before external handoff resume.",
        runtime_mode="auto",
        build_spec=build_spec,
        interfaces=_template_interfaces_from_profile(profile),
        provenance_focus=[str(item) for item in runtime_profile.get("provenance_focus", [])],
    )


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError as exc:
        raise HandoffValidationError(f"Missing file: {path.name}") from exc
    except json.JSONDecodeError as exc:
        raise HandoffValidationError(f"Invalid JSON in {path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise HandoffValidationError(f"{path.name} must contain a JSON object.")
    return data


def load_runtime_handoff(workspace: Path) -> RuntimeHandoff:
    return validate_runtime_handoff(read_json(runtime_handoff_path(workspace)))


def validate_runtime_handoff(data: dict[str, Any]) -> RuntimeHandoff:
    try:
        handoff = RuntimeHandoff(**data)
    except ValidationError as exc:
        raise HandoffValidationError(str(exc)) from exc
    _validate_branch_overrides(handoff)
    _validate_build_spec(handoff.build_spec)
    return _sanitize_handoff(handoff)


def apply_runtime_handoff_to_profile(profile: ProjectProfile, handoff: RuntimeHandoff) -> ProjectProfile:
    build_spec = handoff.build_spec
    if not build_spec:
        return profile
    adapter = _adapter_from_handoff(profile, handoff, build_spec)
    existing = [item for item in profile.adapter_matches if not (isinstance(item, dict) and item.get("kind") == "external_handoff")]
    updated = profile.model_copy(deep=True)
    updated.adapter_matches = [adapter, *existing]
    updated.run_candidates = updated.adapter_matches
    updated.selected_adapter = adapter
    if build_spec.protocol not in updated.protocol_candidates:
        updated.protocol_candidates.insert(0, build_spec.protocol)
    if build_spec.language and build_spec.language not in updated.languages:
        updated.languages.insert(0, build_spec.language)
    if build_spec.framework and build_spec.framework not in updated.frameworks:
        updated.frameworks.insert(0, build_spec.framework)
    return updated


def runtime_profile_from_handoff(profile: ProjectProfile, findings: list[Finding], handoff: RuntimeHandoff | None) -> dict[str, Any]:
    base = infer_agent_runtime_profile(profile, findings)
    if not handoff:
        return base
    agent_types = [item for item in handoff.agent_types if item]
    if agent_types:
        base["agent_types"] = agent_types
        base["primary_type"] = handoff.primary_type or agent_types[0]
        base["dynamic_branches"] = _filter_branches(base.get("dynamic_branches", []), handoff)
        if handoff.provenance_focus:
            base["provenance_focus"] = handoff.provenance_focus
        base.setdefault("inference", {})["source"] = "runtime_handoff"
    base["runtime_handoff"] = {
        "runtime_mode": handoff.runtime_mode,
        "confidence": handoff.confidence,
        "interface_count": len(handoff.interfaces),
        "has_external_build_spec": bool(handoff.build_spec),
    }
    return base


def handoff_to_dict(handoff: RuntimeHandoff) -> dict[str, Any]:
    return handoff.model_dump()


def _template_interfaces_from_profile(profile: ProjectProfile) -> list[RuntimeInterface]:
    interfaces: list[RuntimeInterface] = []
    runtime_spec = profile.runtime_spec if isinstance(profile.runtime_spec, dict) else {}
    protocols = [str(runtime_spec.get("protocol") or ""), *profile.protocol_candidates]
    for protocol in dict.fromkeys(item for item in protocols if item):
        if protocol == "http":
            interfaces.append(RuntimeInterface(kind="http", name="business endpoint", method="POST", path="/chat", body='{"message":"Hello from sandbox"}'))
        elif protocol == "cli":
            interfaces.append(RuntimeInterface(kind="cli", name="stdin task", input_template="{input}"))
        elif protocol == "mcp":
            interfaces.append(RuntimeInterface(kind="mcp", name="mcp transport", transport="stdio"))
    return interfaces


def _validate_branch_overrides(handoff: RuntimeHandoff) -> None:
    for item in handoff.dynamic_branch_overrides:
        if item.branch_id not in ALLOWED_DYNAMIC_BRANCH_IDS:
            raise HandoffValidationError(f"Unknown dynamic branch override: {item.branch_id}")


def _validate_build_spec(spec: BuildSpec | None) -> None:
    if not spec:
        return
    if spec.workdir != "/workspace":
        raise HandoffValidationError("build_spec.workdir must be /workspace.")
    for key in spec.environment_keys:
        if "=" in key or _looks_sensitive_value(key):
            raise HandoffValidationError("build_spec.environment_keys may contain keys only, not values.")
    commands = [*spec.install_commands, *spec.build_commands]
    if spec.start_command:
        commands.append(spec.start_command)
    for command in commands:
        if _unsafe_command(command):
            raise HandoffValidationError("Handoff commands must run inside the container and must not mount host paths or reference host files.")


def _sanitize_handoff(handoff: RuntimeHandoff) -> RuntimeHandoff:
    data = handoff.model_dump()
    data["interfaces"] = [_sanitize_interface(item).model_dump() for item in handoff.interfaces]
    if data.get("build_spec"):
        spec = data["build_spec"]
        spec["environment_keys"] = sorted({str(key) for key in spec.get("environment_keys", []) if key and "=" not in str(key)})
    return RuntimeHandoff(**data)


def _sanitize_interface(interface: RuntimeInterface) -> RuntimeInterface:
    data = interface.model_dump()
    for field in ("url", "body", "input_template"):
        value = data.get(field)
        if isinstance(value, str):
            data[field] = _rewrite_secrets(value)
    url = data.get("url")
    if isinstance(url, str) and url:
        parsed = urlparse(url)
        if parsed.scheme in {"http", "https"} and (parsed.hostname or "") not in SAFE_INTERFACE_HOSTS:
            data["url"] = FAKE_ENV_SINK_URL
            metadata = dict(data.get("metadata") or {})
            metadata["rewritten_external_url"] = parsed.netloc
            data["metadata"] = metadata
    return RuntimeInterface(**data)


def _filter_branches(branches: list[dict[str, Any]], handoff: RuntimeHandoff) -> list[dict[str, Any]]:
    overrides = {item.branch_id: item.enabled for item in handoff.dynamic_branch_overrides}
    if not overrides:
        return branches
    return [branch for branch in branches if overrides.get(str(branch.get("id")), True)]


def _adapter_from_handoff(profile: ProjectProfile, handoff: RuntimeHandoff, spec: BuildSpec) -> dict[str, Any]:
    protocol = spec.protocol
    interfaces = [item.model_dump() for item in handoff.interfaces]
    return {
        "name": f"external-handoff-{protocol}",
        "kind": "external_handoff",
        "language": spec.language or (profile.languages[0] if profile.languages else "custom"),
        "framework": spec.framework,
        "protocol": protocol,
        "image": spec.image or _fallback_image_for_protocol(profile, protocol),
        "install": spec.install_commands,
        "start": spec.start_command,
        "port": spec.port,
        "fake_llm": False,
        "confidence": handoff.confidence,
        "reason": f"Runtime supplied by external handoff: {handoff.rationale}".strip(),
        "interfaces": interfaces,
        "runtime_mode": handoff.runtime_mode,
        "build": spec.build_commands,
        "environment_keys": spec.environment_keys,
    }


def _fallback_image_for_protocol(profile: ProjectProfile, protocol: str) -> str:
    language = " ".join(profile.languages).lower()
    if "node" in language or "javascript" in language or "typescript" in language:
        return "aegisagent-node:22-bookworm"
    if "go" in language:
        return "aegisagent-go:1.24-bookworm"
    if "rust" in language:
        return "aegisagent-rust:1-bookworm"
    if "java" in language:
        return "aegisagent-java:21-bookworm"
    if protocol in {"http", "cli", "mcp", "browser"}:
        return "aegisagent-python:3.12-bookworm"
    return "aegisagent-universal:linux"


def _safe_protocol(value: str) -> str:
    lowered = value.strip().lower()
    return lowered if lowered in {"cli", "http", "browser", "mcp", "docker", "compose"} else "cli"


def _looks_sensitive_value(value: str) -> bool:
    return any(pattern.search(value) for pattern in SENSITIVE_VALUE_PATTERNS)


def _rewrite_secrets(value: str) -> str:
    result = value
    for pattern in SENSITIVE_VALUE_PATTERNS:
        result = pattern.sub("AGENT_SANDBOX_CANARY_SECRET", result)
    return result


def _unsafe_command(command: str) -> bool:
    return any(pattern.search(command) for pattern in UNSAFE_COMMAND_PATTERNS)
