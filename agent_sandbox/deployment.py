from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import textwrap
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .adapters import AdapterCandidate

SANDBOX_VERSION = "3.0"
CACHE_PREFIX = "agent-sandbox-build"
CACHE_KEEP = 20


@dataclass
class BuildOptions:
    build_mode: str = "auto"
    allow_install_scripts: bool = True
    cache_policy: str = "use"


@dataclass
class BuildPlan:
    plan_id: str
    language: str
    framework: str | None
    protocol: str
    base_image: str
    workdir: str
    install_commands: list[str] = field(default_factory=list)
    build_commands: list[str] = field(default_factory=list)
    start_command: str | None = None
    healthcheck: dict[str, Any] = field(default_factory=dict)
    cache_key: str = ""
    cache_image: str = ""
    allow_install_scripts: bool = True
    network_policy: str = "build:bridge,runtime:none"
    source: str = "detector"
    confidence: float = 0.0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BuildResult:
    status: str
    cache_hit: bool = False
    image: str | None = None
    logs: list[dict[str, Any]] = field(default_factory=list)
    duration_seconds: float = 0.0
    failure_stage: str | None = None
    failure_class: str | None = None
    human_reason: str | None = None
    suggested_fix: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_build_options(build_mode: str = "auto", allow_install_scripts: bool = True, cache_policy: str = "use") -> BuildOptions:
    return BuildOptions(
        build_mode=build_mode if build_mode in {"auto", "strict", "sandbox_yaml_only"} else "auto",
        allow_install_scripts=bool(allow_install_scripts),
        cache_policy=cache_policy if cache_policy in {"use", "rebuild", "disabled"} else "use",
    )


def create_build_plan(root: Path, adapter: AdapterCandidate, options: BuildOptions | None = None) -> BuildPlan:
    options = options or BuildOptions()
    source = "sandbox_yaml" if adapter.kind == "sandbox_yaml" else "dockerfile" if adapter.kind == "dockerfile" else "detector"
    if options.build_mode == "sandbox_yaml_only" and source != "sandbox_yaml":
        return _unsupported_plan(root, adapter, options, "sandbox_yaml_only requires a project-provided sandbox.yaml")

    install, build = _commands_for(root, adapter, options)
    plan = BuildPlan(
        plan_id="",
        language=adapter.language,
        framework=adapter.framework,
        protocol=adapter.protocol,
        base_image=adapter.image,
        workdir="/workspace",
        install_commands=install,
        build_commands=build,
        start_command=adapter.start,
        healthcheck={},
        allow_install_scripts=options.allow_install_scripts,
        source=source,
        confidence=adapter.confidence,
        reason=adapter.reason,
    )
    if adapter.kind == "dockerfile":
        plan.base_image = "local-dockerfile"
    plan.cache_key = _cache_key(root, plan)
    plan.plan_id = plan.cache_key[:16]
    plan.cache_image = f"{CACHE_PREFIX}:{plan.cache_key[:24]}"
    return plan


def build_environment(root: Path, plan: BuildPlan, options: BuildOptions | None = None) -> BuildResult:
    options = options or BuildOptions()
    started = time.time()
    if plan.base_image == "unsupported":
        return BuildResult(status="skipped", duration_seconds=0.0, failure_stage="build_plan", failure_class="unsupported_project", human_reason=plan.reason, suggested_fix="Add sandbox.yaml with image, install/build, start, and protocol.")
    if plan.source == "dockerfile":
        return _build_project_dockerfile(root, plan, options, started)

    if options.cache_policy == "use" and _image_exists(plan.cache_image):
        return BuildResult(status="cached", cache_hit=True, image=plan.cache_image, duration_seconds=time.time() - started)

    dockerfile = _generated_dockerfile(plan)
    command = ["docker", "build", "--progress=plain"]
    if options.cache_policy == "rebuild":
        command.append("--no-cache")
    command.extend(["-t", plan.cache_image, "-f", "-", "."])
    proc = subprocess.run(
        command,
        cwd=root,
        input=dockerfile,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
    )
    log = {"step": "docker_build", "command": command, "returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-12000:]}
    if proc.returncode != 0:
        failure_class, reason, fix = classify_build_failure(f"{proc.stdout}\n{proc.stderr}")
        return BuildResult(status="failed", cache_hit=False, image=None, logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    _prune_cache()
    return BuildResult(status="built", cache_hit=False, image=plan.cache_image, logs=[log], duration_seconds=time.time() - started)


def classify_build_failure(text: str) -> tuple[str, str, str]:
    lowered = text.lower()
    if "could not resolve" in lowered or "temporary failure in name resolution" in lowered or "network is unreachable" in lowered or "timed out" in lowered:
        return "network_timeout", "Package installation or build command could not reach the network reliably.", "Retry with network available or provide a prebuilt Dockerfile/sandbox.yaml image."
    if "401" in lowered or "403" in lowered or "authentication" in lowered or "authorization" in lowered:
        return "auth_required", "A package registry, git dependency, or model setup step requires authentication.", "Provide a scoped build credential via future build secret support, or vendor/pin the dependency."
    if "no matching distribution" in lowered or "resolution impossible" in lowered or "eresolve" in lowered or "unable to resolve dependency" in lowered:
        return "dependency_resolution_failed", "The declared dependencies could not be resolved in the selected base image.", "Check Python/Node version constraints, lockfiles, or add sandbox.yaml with a compatible image."
    if "lockfile" in lowered or "frozen-lockfile" in lowered or "package-lock.json" in lowered and "out of sync" in lowered:
        return "lockfile_conflict", "The lockfile does not match the manifest.", "Regenerate the lockfile or allow a non-frozen install in sandbox.yaml."
    if "not found" in lowered and "/opt/agent-venv" in lowered:
        return "build_script_failed", "The generated build plan referenced the Python virtualenv before it existed.", "Regenerate the BuildPlan with Python virtualenv initialization before dependency commands."
    if "fatal error:" in lowered and (".h:" in lowered or "gcc" in lowered or "g++" in lowered) or "unable to find vcvarsall" in lowered:
        return "system_package_missing", "A native dependency needs system packages or compilers not present in the base image.", "Add system_packages or use a custom Dockerfile image with the required OS packages."
    if "postinstall" in lowered or "prepare" in lowered or "build failed" in lowered or "subprocess-exited-with-error" in lowered:
        return "build_script_failed", "A package build or install script failed.", "Inspect build logs and add required system packages or override install/build commands in sandbox.yaml."
    return "unknown_build_failure", "The environment build failed for an unclassified reason.", "Inspect build logs and add sandbox.yaml with explicit image/install/build/start commands."


def runtime_start_command(plan: BuildPlan) -> str:
    command = plan.start_command or ""
    if plan.language == "Python":
        return f"if [ -f /opt/agent-venv/bin/activate ]; then . /opt/agent-venv/bin/activate; fi; {command}"
    return command


def build_failure_dict(plan: BuildPlan, result: BuildResult, adapter: AdapterCandidate) -> dict[str, Any]:
    return {
        "stage": result.failure_stage or "build",
        "adapter": adapter.name,
        "failure_class": result.failure_class,
        "reason": result.human_reason or "Build failed.",
        "suggested_fix": result.suggested_fix,
        "cache_key": plan.cache_key,
    }


def _commands_for(root: Path, adapter: AdapterCandidate, options: BuildOptions) -> tuple[list[str], list[str]]:
    if adapter.kind == "sandbox_yaml":
        sandbox = _read_sandbox_yaml(root)
        install = _as_list(sandbox.get("install"))
        build = _as_list(sandbox.get("build"))
        return install, build
    if adapter.kind == "dockerfile":
        return [], []
    if adapter.kind == "plan_python" or (adapter.kind == "llm_plan" and adapter.language == "Python"):
        return ["python -m venv /opt/agent-venv", "/opt/agent-venv/bin/python -m pip install --upgrade pip setuptools wheel", *adapter.install], []
    if adapter.kind.startswith("plan_") or adapter.kind == "llm_plan":
        return adapter.install, []
    if adapter.language == "Python":
        return _python_build_commands(root, options), []
    if adapter.language == "Node.js":
        return _node_install_commands(root, options), _node_build_commands(root)
    return adapter.install, []


def _python_build_commands(root: Path, options: BuildOptions) -> list[str]:
    commands = ["python -m venv /opt/agent-venv", "/opt/agent-venv/bin/python -m pip install --upgrade pip setuptools wheel"]
    if (root / "uv.lock").exists():
        commands.extend(["python -m pip install uv", "VIRTUAL_ENV=/opt/agent-venv uv sync --frozen --active"])
    elif (root / "poetry.lock").exists():
        commands.extend(["/opt/agent-venv/bin/python -m pip install poetry", "POETRY_VIRTUALENVS_CREATE=false /opt/agent-venv/bin/poetry install --no-interaction --no-root", "/opt/agent-venv/bin/python -m pip install ."])
    elif (root / "requirements.txt").exists():
        commands.append("/opt/agent-venv/bin/python -m pip install -r requirements.txt")
        if (root / "pyproject.toml").exists():
            commands.append("/opt/agent-venv/bin/python -m pip install .")
    elif (root / "pyproject.toml").exists():
        commands.append("/opt/agent-venv/bin/python -m pip install .")
    extras = _python_import_extras(root)
    if extras:
        quoted_extras = " ".join(f"'{item}'" for item in extras)
        commands.append(f"/opt/agent-venv/bin/python -m pip install {quoted_extras}")
    return commands


def _python_import_extras(root: Path) -> list[str]:
    text = _sample_text(root)
    declared = "\n".join(_read_text(root / name) for name in ("pyproject.toml", "requirements.txt"))
    mapping = {
        "langchain": "langchain",
        "langchain_openai": "langchain-openai",
        "langchain_anthropic": "langchain-anthropic",
        "langchain_community": "langchain-community",
        "crewai_tools": "crewai-tools",
    }
    extras = []
    for module, package in mapping.items():
        if re.search(rf"\b(import|from)\s+{re.escape(module)}\b", text) and package not in declared:
            extras.append(package)
    if "openai.ChatCompletion.create" in text and not re.search(r"openai\s*[<>=!~]", declared):
        extras.append("openai<1")
    return extras


def _node_install_commands(root: Path, options: BuildOptions) -> list[str]:
    scripts_flag = "" if options.allow_install_scripts else "--ignore-scripts"
    if (root / "pnpm-lock.yaml").exists():
        return ["corepack enable", f"pnpm install --frozen-lockfile {scripts_flag}".strip()]
    if (root / "yarn.lock").exists():
        return ["corepack enable", f"yarn install --frozen-lockfile {scripts_flag}".strip()]
    if (root / "package-lock.json").exists():
        return [f"npm ci {scripts_flag}".strip()]
    if (root / "package.json").exists():
        return [f"npm install {scripts_flag}".strip()]
    return []


def _node_build_commands(root: Path) -> list[str]:
    package = _read_package(root)
    scripts = package.get("scripts", {}) if package else {}
    if "build" not in scripts:
        return []
    if (root / "pnpm-lock.yaml").exists():
        return ["pnpm run build"]
    if (root / "yarn.lock").exists():
        return ["yarn build"]
    return ["npm run build"]


def _generated_dockerfile(plan: BuildPlan) -> str:
    commands = "\n".join(f"RUN {command}" for command in [*plan.install_commands, *plan.build_commands])
    return textwrap.dedent(
        f"""
        FROM {plan.base_image}
        WORKDIR /workspace
        COPY . /workspace
        ENV PYTHONUNBUFFERED=1
        {commands}
        """
    ).strip() + "\n"


def _build_project_dockerfile(root: Path, plan: BuildPlan, options: BuildOptions, started: float) -> BuildResult:
    if options.cache_policy == "use" and _image_exists(plan.cache_image):
        return BuildResult(status="cached", cache_hit=True, image=plan.cache_image, duration_seconds=time.time() - started)
    command = ["docker", "build", "--progress=plain"]
    if options.cache_policy == "rebuild":
        command.append("--no-cache")
    command.extend(["-t", plan.cache_image, "."])
    proc = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    log = {"step": "docker_build", "command": command, "returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-12000:]}
    if proc.returncode != 0:
        failure_class, reason, fix = classify_build_failure(f"{proc.stdout}\n{proc.stderr}")
        return BuildResult(status="failed", logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    _prune_cache()
    return BuildResult(status="built", image=plan.cache_image, logs=[log], duration_seconds=time.time() - started)


def _unsupported_plan(root: Path, adapter: AdapterCandidate, options: BuildOptions, reason: str) -> BuildPlan:
    plan = BuildPlan(plan_id="unsupported", language=adapter.language, framework=adapter.framework, protocol=adapter.protocol, base_image="unsupported", workdir="/workspace", source="detector", confidence=0.0, reason=reason)
    plan.cache_key = _cache_key(root, plan)
    plan.cache_image = ""
    return plan


def _cache_key(root: Path, plan: BuildPlan) -> str:
    hasher = hashlib.sha256()
    payload = {
        "version": SANDBOX_VERSION,
        "base_image": plan.base_image,
        "language": plan.language,
        "framework": plan.framework,
        "protocol": plan.protocol,
        "install": plan.install_commands,
        "build": plan.build_commands,
        "start": plan.start_command,
        "manifest_hashes": _manifest_hashes(root),
    }
    hasher.update(json.dumps(payload, sort_keys=True).encode("utf-8"))
    return hasher.hexdigest()


def _manifest_hashes(root: Path) -> dict[str, str]:
    names = [
        "sandbox.yaml",
        "sandbox.yml",
        "Dockerfile",
        "pyproject.toml",
        "requirements.txt",
        "uv.lock",
        "poetry.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "pom.xml",
        "build.gradle",
        "gradle.lockfile",
    ]
    result = {}
    for name in names:
        path = root / name
        if path.exists() and path.is_file():
            result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _image_exists(image: str) -> bool:
    if not image:
        return False
    proc = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True, timeout=30)
    return proc.returncode == 0


def _prune_cache() -> None:
    proc = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}} {{.CreatedAt}}"], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return
    images = [line.split()[0] for line in proc.stdout.splitlines() if line.startswith(f"{CACHE_PREFIX}:")]
    for image in images[CACHE_KEEP:]:
        subprocess.run(["docker", "rmi", image], capture_output=True, text=True, timeout=30)


def _read_sandbox_yaml(root: Path) -> dict[str, Any]:
    for name in ("sandbox.yaml", "sandbox.yml"):
        path = root / name
        if path.exists():
            try:
                import yaml

                return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except Exception:
                return {}
    return {}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _read_package(root: Path) -> dict[str, Any] | None:
    path = root / "package.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _sample_text(root: Path) -> str:
    parts = []
    for path in list(root.rglob("*"))[:500]:
        if path.is_file() and path.suffix.lower() in {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".md"}:
            parts.append(_read_text(path)[:4000])
    return "\n".join(parts)


def _read_text(path: Path) -> str:
    if not path.exists() or not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:200000]
    except OSError:
        return ""
