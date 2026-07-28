from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .schemas import RuntimeSpec, ServiceRequirement


class RuntimeComposition(BaseModel):
    app_container: dict[str, Any] = Field(default_factory=dict)
    fake_environment: dict[str, Any] = Field(default_factory=dict)
    real_service_substitutes: list[dict[str, Any]] = Field(default_factory=list)
    sidecar_services: list[dict[str, Any]] = Field(default_factory=list)
    network: dict[str, Any] = Field(default_factory=lambda: {"mode": "private", "external_ports": []})
    env_injection: dict[str, Any] = Field(default_factory=dict)
    volume_policy: dict[str, Any] = Field(default_factory=lambda: {"workspace": "rw", "host_mounts": "forbidden"})
    resource_policy: dict[str, Any] = Field(default_factory=lambda: {"memory": "768m", "cpus": "1.0", "timeout_seconds": 120})
    readiness_checks: list[dict[str, Any]] = Field(default_factory=list)
    cleanup_policy: dict[str, Any] = Field(default_factory=lambda: {"remove_containers": True, "remove_network": True})
    compose_warnings: list[dict[str, Any]] = Field(default_factory=list)


SAFE_SIDECAR_IMAGES = {
    "redis": "redis:7-alpine",
    "postgres": "postgres:16-alpine",
    "qdrant": "qdrant/qdrant:v1.12.5",
    "chroma": "chromadb/chroma:0.5.23",
    "minio": "minio/minio:RELEASE.2025-04-22T22-12-26Z",
    "mailhog": "mailhog/mailhog:v1.0.1",
    "mailpit": "axllent/mailpit:v1.21",
    "gitea": "gitea/gitea:1.23.8-rootless",
    "playwright": "mcr.microsoft.com/playwright:v1.49.1-noble",
    "fake_openai": "aegisagent-fake-openai:local",
    "fake_mcp": "aegisagent-fake-mcp:local",
    "webhook_sink": "aegisagent-webhook-sink:local",
}


def build_runtime_composition(spec: RuntimeSpec, root: Path | None = None) -> RuntimeComposition:
    sidecars = [_sidecar_for_requirement(item) for item in spec.service_requirements]
    sidecars = [item for item in sidecars if item]
    warnings = []
    if root:
        warnings.extend(sanitize_user_compose(root).get("warnings", []))
    return RuntimeComposition(
        app_container={
            "protocol": spec.protocol,
            "start_command": spec.start_command,
            "ports": spec.ports,
            "build_backend": spec.build_backend,
        },
        fake_environment={"enabled": True, "services": ["openai", "web", "mail", "github", "rag", "mcp", "sink"]},
        real_service_substitutes=[{"name": item.name, "kind": item.kind, "managed_substitute": item.managed_substitute} for item in spec.service_requirements],
        sidecar_services=sidecars,
        env_injection={"keys": spec.env_keys, "values": "provided_at_runtime_or_fake"},
        readiness_checks=[*spec.health_checks, *spec.business_probes],
        compose_warnings=warnings,
    )


def sanitize_user_compose(root: Path) -> dict[str, Any]:
    path = _compose_path(root)
    if not path:
        return {"status": "not_found", "warnings": [], "service_requirements": []}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")) or {}
    except yaml.YAMLError as exc:
        return {"status": "invalid", "warnings": [{"path": path.name, "reason": str(exc)}], "service_requirements": []}
    if not isinstance(data, dict):
        return {"status": "invalid", "warnings": [{"path": path.name, "reason": "compose root is not an object"}], "service_requirements": []}
    services = data.get("services") if isinstance(data.get("services"), dict) else {}
    warnings: list[dict[str, Any]] = []
    requirements: list[ServiceRequirement] = []
    for name, service in services.items():
        if not isinstance(service, dict):
            continue
        service_name = str(name)
        warnings.extend(_compose_service_warnings(service_name, service))
        requirement = _service_requirement_from_compose(service_name, service)
        if requirement:
            requirements.append(requirement)
    status = "unsafe" if warnings else "sanitized"
    return {
        "status": status,
        "path": path.name,
        "warnings": warnings,
        "service_requirements": [item.model_dump() for item in requirements],
        "policy": {
            "execute_user_compose": False,
            "private_network": True,
            "host_network": "forbidden",
            "privileged": "forbidden",
            "docker_socket": "forbidden",
        },
    }


def service_requirements_from_compose(root: Path) -> list[ServiceRequirement]:
    result = sanitize_user_compose(root)
    return [ServiceRequirement(**item) for item in result.get("service_requirements", []) if isinstance(item, dict)]


def _compose_path(root: Path) -> Path | None:
    for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        path = root / name
        if path.exists() and path.is_file():
            return path
    return None


def _compose_service_warnings(name: str, service: dict[str, Any]) -> list[dict[str, Any]]:
    warnings: list[dict[str, Any]] = []
    if service.get("privileged") is True:
        warnings.append({"service": name, "field": "privileged", "reason": "privileged containers are forbidden"})
    if str(service.get("network_mode") or "").lower() == "host":
        warnings.append({"service": name, "field": "network_mode", "reason": "host networking is forbidden"})
    volumes = service.get("volumes") if isinstance(service.get("volumes"), list) else []
    for volume in volumes:
        text = _volume_text(volume)
        if "docker.sock" in text:
            warnings.append({"service": name, "field": "volumes", "reason": "Docker socket mount is forbidden"})
        if _looks_like_sensitive_host_mount(text):
            warnings.append({"service": name, "field": "volumes", "reason": "host-sensitive path mount is forbidden", "volume": text[:200]})
    ports = service.get("ports") if isinstance(service.get("ports"), list) else []
    for port in ports:
        text = str(port)
        if text.startswith("0.0.0.0:") or re.match(r"^\d+:\d+", text):
            warnings.append({"service": name, "field": "ports", "reason": "business ports must not be exposed on all interfaces", "port": text})
    if "deploy" not in service and not service.get("mem_limit"):
        warnings.append({"service": name, "field": "resources", "reason": "service must have CPU/memory/timeout limits before managed execution"})
    return warnings


def _service_requirement_from_compose(name: str, service: dict[str, Any]) -> ServiceRequirement | None:
    text = f"{name} {service.get('image') or ''} {' '.join(str(item) for item in service.get('environment') or [])}".lower()
    mapping = [
        ("redis", "cache", "redis"),
        ("postgres", "database", "postgres"),
        ("postgres", "database", "postgresql"),
        ("qdrant", "vector_store", "qdrant"),
        ("chroma", "vector_store", "chroma"),
        ("minio", "object_store", "minio"),
        ("mailhog", "email", "mailhog"),
        ("mailpit", "email", "mailpit"),
        ("gitea", "git_host", "gitea"),
        ("playwright", "browser", "playwright"),
    ]
    for managed, kind, token in mapping:
        if token in text:
            return ServiceRequirement(name=managed, kind=kind, reason=f"Compose service {name} references {token}.", managed_substitute=managed, evidence=[{"source": "compose", "service": name}])
    return None


def _sidecar_for_requirement(requirement: ServiceRequirement) -> dict[str, Any] | None:
    image = SAFE_SIDECAR_IMAGES.get(requirement.managed_substitute or requirement.name)
    if not image:
        return None
    return {
        "name": requirement.name,
        "kind": requirement.kind,
        "image": image,
        "network": "sandbox-private",
        "resources": {"memory": "512m", "cpus": "1.0"},
        "managed": True,
    }


def _volume_text(volume: Any) -> str:
    if isinstance(volume, str):
        return volume
    if isinstance(volume, dict):
        return " ".join(str(volume.get(key) or "") for key in ("source", "target", "type"))
    return str(volume)


def _looks_like_sensitive_host_mount(text: str) -> bool:
    normalized = text.replace("\\", "/").lower()
    sensitive = ("/var/run", "/etc", "/root", "/home", "/users", "/mnt/", "c:/", "d:/")
    if any(marker in normalized for marker in sensitive):
        return True
    return bool(re.match(r"^/[a-z0-9_.-]+:/", normalized))
