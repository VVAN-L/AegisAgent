from __future__ import annotations

import subprocess
from dataclasses import asdict, dataclass, field
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol

from .adapters import AdapterCandidate
from .deployment import BuildOptions, BuildPlan, BuildResult, build_environment, create_build_plan, _image_exists
from .external_tools import resolve_executable
from .runtime_detection import runtime_spec_to_adapter
from .schemas import RuntimeSpec


@dataclass
class BuildBackendCapability:
    name: str
    available: bool
    confidence: float = 0.0
    reason: str = ""
    executable: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BuildBackendPlan:
    backend: str
    capability: BuildBackendCapability
    internal_plan: BuildPlan | None = None
    external_plan: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "capability": self.capability.to_dict(),
            "internal_plan": self.internal_plan.to_dict() if self.internal_plan else None,
            "external_plan": self.external_plan,
        }


class BuildBackend(Protocol):
    name: str

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability: ...

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan: ...

    def build(self, root: Path, plan: BuildBackendPlan, options: BuildOptions | None = None) -> BuildResult: ...


class InternalBuildBackend:
    name = "internal"

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability:
        return BuildBackendCapability(self.name, True, 0.85, "AegisAgent internal Dockerfile generation is always available.")

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
        adapter = runtime_spec_to_adapter(runtime_spec)
        internal = create_build_plan(root, adapter, options or BuildOptions())
        internal.build_backend = self.name
        return BuildBackendPlan(self.name, self.detect(root, runtime_spec), internal)

    def build(self, root: Path, plan: BuildBackendPlan, options: BuildOptions | None = None) -> BuildResult:
        if not plan.internal_plan:
            return BuildResult(status="skipped", failure_stage="build_plan", failure_class="missing_internal_plan", human_reason="Internal backend has no compatible BuildPlan.")
        return build_environment(root, plan.internal_plan, options or BuildOptions())


class DockerfileBuildBackend(InternalBuildBackend):
    name = "dockerfile"

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability:
        available = (root / "Dockerfile").exists()
        return BuildBackendCapability(self.name, available, 0.8 if available else 0.0, "Project Dockerfile exists." if available else "No project Dockerfile.")

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
        adapter = runtime_spec_to_adapter(runtime_spec, AdapterCandidate("dockerfile", "dockerfile", "Docker", runtime_spec.primary_framework, "docker", "local-dockerfile", confidence=runtime_spec.confidence, reason="RuntimeSpec selected project Dockerfile."))
        internal = create_build_plan(root, adapter, options or BuildOptions())
        internal.build_backend = self.name
        return BuildBackendPlan(self.name, self.detect(root, runtime_spec), internal)


class ExternalLaunchBuildBackend(InternalBuildBackend):
    name = "external_launch"

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability:
        image = ((runtime_spec.build_inputs.get("adapter") or {}) if isinstance(runtime_spec.build_inputs, dict) else {}).get("image")
        return BuildBackendCapability(self.name, bool(image), 0.95 if image else 0.2, "External launch validates the supplied image and skips build.")

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
        adapter = runtime_spec_to_adapter(runtime_spec)
        adapter.kind = "external_handoff"
        adapter.runtime_mode = "external_launch"
        internal = create_build_plan(root, adapter, options or BuildOptions())
        internal.build_backend = self.name
        return BuildBackendPlan(self.name, self.detect(root, runtime_spec), internal)

    def build(self, root: Path, plan: BuildBackendPlan, options: BuildOptions | None = None) -> BuildResult:
        image = plan.internal_plan.base_image if plan.internal_plan else None
        if not image:
            return BuildResult(status="failed", failure_stage="external_launch", failure_class="runtime_image_missing", human_reason="External launch did not declare a runtime image.", final_plan=plan.to_dict())
        if not _image_exists(image):
            return BuildResult(
                status="failed",
                image=image,
                failure_stage="external_launch",
                failure_class="runtime_image_missing",
                human_reason=f"External launch image is not available locally: {image}",
                suggested_fix="Pull or rebuild the declared test image before resuming the runtime handoff.",
                final_plan=plan.to_dict(),
            )
        return BuildResult(
            status="external_launch",
            cache_hit=True,
            image=image,
            logs=[{"step": "external_launch_image", "returncode": 0, "stdout": f"Using external handoff image directly: {image}", "stderr": ""}],
            final_plan=plan.to_dict(),
        )


class NixpacksBuildBackend(InternalBuildBackend):
    name = "nixpacks"

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability:
        executable = resolve_executable("nixpacks")
        return BuildBackendCapability(self.name, bool(executable), 0.7 if executable else 0.35, "nixpacks CLI detected." if executable else "nixpacks CLI unavailable; internal backend can still build.", executable)

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
        capability = self.detect(root, runtime_spec)
        external_plan = {"command": ["nixpacks", "plan", str(root)], "available": capability.available}
        if capability.available and capability.executable:
            try:
                proc = subprocess.run([capability.executable, "plan", str(root)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
                external_plan.update({"returncode": proc.returncode, "stdout_preview": proc.stdout[-4000:], "stderr_preview": proc.stderr[-1000:]})
            except (subprocess.TimeoutExpired, OSError) as exc:
                external_plan.update({"returncode": -1, "error": str(exc)})
        internal_plan = super().plan(root, runtime_spec, options).internal_plan
        if internal_plan:
            internal_plan.build_backend = self.name
        return BuildBackendPlan(self.name, capability, internal_plan, external_plan)


class PaketoBuildBackend(InternalBuildBackend):
    name = "paketo"

    def detect(self, root: Path, runtime_spec: RuntimeSpec) -> BuildBackendCapability:
        executable = resolve_executable("pack")
        return BuildBackendCapability(self.name, bool(executable), 0.65 if executable else 0.25, "pack CLI detected." if executable else "pack CLI unavailable; internal backend can be used as fallback.", executable)

    def plan(self, root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
        capability = self.detect(root, runtime_spec)
        internal_plan = super().plan(root, runtime_spec, options).internal_plan
        if internal_plan:
            internal_plan.build_backend = self.name
        return BuildBackendPlan(
            self.name,
            capability,
            internal_plan,
            {"command": ["pack", "build", "<image>", "--builder", "paketobuildpacks/builder-jammy-base"], "available": capability.available},
        )


BACKENDS: dict[str, BuildBackend] = {
    "internal": InternalBuildBackend(),
    "dockerfile": DockerfileBuildBackend(),
    "external_launch": ExternalLaunchBuildBackend(),
    "nixpacks": NixpacksBuildBackend(),
    "paketo": PaketoBuildBackend(),
}


def select_build_backend(root: Path, runtime_spec: RuntimeSpec) -> BuildBackend:
    preferred = runtime_spec.build_backend
    if preferred in BACKENDS:
        backend = BACKENDS[preferred]
        if backend.detect(root, runtime_spec).available or preferred in {"internal", "nixpacks", "paketo"}:
            return backend
    if (root / "Dockerfile").exists():
        return BACKENDS["dockerfile"]
    return BACKENDS["internal"]


def create_build_backend_plan(root: Path, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildBackendPlan:
    return select_build_backend(root, runtime_spec).plan(root, runtime_spec, options)


def build_runtime_environment(
    root: Path,
    runtime_spec: RuntimeSpec,
    options: BuildOptions | None = None,
    build_results_by_key: dict[str, BuildResult] | None = None,
) -> tuple[BuildBackendPlan, BuildResult]:
    plan = create_build_backend_plan(root, runtime_spec, options)
    cache_key = plan.internal_plan.cache_key if plan.internal_plan else ""
    if build_results_by_key is not None and cache_key and cache_key in build_results_by_key:
        previous = build_results_by_key[cache_key]
        return plan, replace(
            previous,
            cache_hit=True,
            logs=[
                {
                    "step": "build_backend_reused",
                    "backend": plan.backend,
                    "cache_key": cache_key,
                    "image": previous.image,
                    "status": previous.status,
                    "returncode": 0 if previous.status in {"built", "cached", "external_launch"} else 1,
                }
            ],
            duration_seconds=0.0,
        )
    result = build_backend_plan(root, plan, runtime_spec, options)
    if result.final_plan is None:
        result.final_plan = plan.to_dict()
    if build_results_by_key is not None and cache_key:
        build_results_by_key[cache_key] = result
    return plan, result


def build_backend_plan(root: Path, plan: BuildBackendPlan, runtime_spec: RuntimeSpec, options: BuildOptions | None = None) -> BuildResult:
    backend = BACKENDS.get(plan.backend) or select_build_backend(root, runtime_spec)
    return backend.build(root, plan, options or BuildOptions())


def build_backend_plan_output(plan: BuildBackendPlan) -> dict[str, Any]:
    data = plan.internal_plan.to_dict() if plan.internal_plan else {}
    data["build_backend"] = plan.backend
    data["backend_plan"] = plan.to_dict()
    return data
