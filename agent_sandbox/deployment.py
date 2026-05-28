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

from . import image_reserve
from .adapters import AdapterCandidate
from .image_reserve import OFFICIAL_IMAGES

SANDBOX_VERSION = "4.0"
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
    source = (
        "sandbox_yaml"
        if adapter.kind == "sandbox_yaml"
        else "dockerfile"
        if adapter.kind == "dockerfile"
        else "llm_suggested"
        if adapter.kind == "llm_plan"
        else "detector"
    )
    if options.build_mode == "sandbox_yaml_only" and source != "sandbox_yaml":
        return _unsupported_plan(root, adapter, options, "sandbox_yaml_only requires a project-provided sandbox.yaml")

    install, build = _commands_for(root, adapter, options)
    base_image, image_reason = _resolve_base_image(adapter.image, adapter.language, adapter.framework, source)
    install = _normalize_commands_for_image(install, base_image)
    build = _normalize_commands_for_image(build, base_image)
    plan = BuildPlan(
        plan_id="",
        language=adapter.language,
        framework=adapter.framework,
        protocol=adapter.protocol,
        base_image=base_image,
        workdir="/workspace",
        install_commands=install,
        build_commands=build,
        start_command=adapter.start,
        healthcheck={},
        allow_install_scripts=options.allow_install_scripts,
        source=source,
        confidence=adapter.confidence,
        reason=f"{adapter.reason} {image_reason}".strip(),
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

    dockerfile = _generated_dockerfile(root, plan)
    command = ["docker", "build", "--progress=plain"]
    if options.cache_policy == "rebuild":
        command.append("--no-cache")
    command.extend(["-t", plan.cache_image, "-f", "-", "."])
    try:
        proc = subprocess.run(
            command,
            cwd=root,
            input=dockerfile,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
            env={**os.environ, "DOCKER_BUILDKIT": "1"},
        )
    except subprocess.TimeoutExpired as exc:
        log = {"step": "docker_build", "command": command, "returncode": -1, "stdout": _tail(exc.stdout), "stderr": f"Timed out after {exc.timeout}s"}
        failure_class, reason, fix = classify_build_failure(log["stderr"])
        return BuildResult(status="failed", cache_hit=False, image=None, logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    log = {"step": "docker_build", "command": command, "returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-12000:]}
    if proc.returncode != 0:
        failure_class, reason, fix = classify_build_failure(f"{proc.stdout}\n{proc.stderr}")
        return BuildResult(status="failed", cache_hit=False, image=None, logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    _prune_cache(keep_image=plan.cache_image)
    return BuildResult(status="built", cache_hit=False, image=plan.cache_image, logs=[log], duration_seconds=time.time() - started)


def classify_build_failure(text: str) -> tuple[str, str, str]:
    lowered = text.lower()
    if (
        "could not resolve" in lowered
        or "temporary failure in name resolution" in lowered
        or "network is unreachable" in lowered
        or "timed out" in lowered
        or "failed to fetch oauth token" in lowered and ("dial tcp" in lowered or "connectex" in lowered)
        or "connection refused" in lowered
        or "connection attempt failed" in lowered
    ):
        return "network_timeout", "Package installation or build command could not reach the network reliably.", "Retry with network available or provide a prebuilt Dockerfile/sandbox.yaml image."
    if "401" in lowered or "403" in lowered or "authentication" in lowered or "authorization" in lowered:
        return "auth_required", "A package registry, git dependency, or model setup step requires authentication.", "Provide a scoped build credential via future build secret support, or vendor/pin the dependency."
    if "no matching distribution" in lowered or "resolution impossible" in lowered or "eresolve" in lowered or "unable to resolve dependency" in lowered:
        return "dependency_resolution_failed", "The declared dependencies could not be resolved in the selected base image.", "Check Python/Node version constraints, lockfiles, or add sandbox.yaml with a compatible image."
    if "lockfile" in lowered or "frozen-lockfile" in lowered or "package-lock.json" in lowered and "out of sync" in lowered:
        return "lockfile_conflict", "The lockfile does not match the manifest.", "Regenerate the lockfile or allow a non-frozen install in sandbox.yaml."
    if "not found" in lowered and "/opt/agent-venv" in lowered:
        return "build_script_failed", "The generated build plan referenced the Python virtualenv before it existed.", "Regenerate the BuildPlan with Python virtualenv initialization before dependency commands."
    if (
        "the system library" in lowered and "was not found" in lowered
        or "pkg-config exited with status code" in lowered
        or "needs to be installed" in lowered
        or "fatal error:" in lowered and (".h:" in lowered or "gcc" in lowered or "g++" in lowered)
        or "unable to find vcvarsall" in lowered
    ):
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


def _generated_dockerfile(root: Path, plan: BuildPlan) -> str:
    if _can_layer_java_maven_project(root, plan):
        return _generated_java_maven_dockerfile(root, plan)
    if _can_layer_java_gradle_project(root, plan):
        return _generated_java_gradle_dockerfile(root, plan)
    commands = "\n".join(_run_instruction(command) for command in [*plan.install_commands, *plan.build_commands])
    return textwrap.dedent(
        f"""
        # syntax=docker/dockerfile:1.7
        FROM {plan.base_image}
        WORKDIR /workspace
        COPY . /workspace
        ENV PYTHONUNBUFFERED=1
        {commands}
        """
    ).strip() + "\n"


def _generated_java_gradle_dockerfile(root: Path, plan: BuildPlan) -> str:
    manifest_only, after_copy = _split_manifest_only_gradle_commands([*plan.install_commands, *plan.build_commands])
    manifest_commands = "\n".join(_run_instruction(command) for command in manifest_only)
    source_commands = "\n".join(_run_instruction(command) for command in after_copy)
    manifest_copies = []
    for name in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.properties"):
        if (root / name).exists():
            manifest_copies.append(f"COPY {name} ./")
    if (root / "gradle").exists():
        manifest_copies.append("COPY gradle ./gradle")
    if (root / "gradlew").exists():
        manifest_copies.append("COPY gradlew ./")
    if (root / "gradlew.bat").exists():
        manifest_copies.append("COPY gradlew.bat ./")
    copy_lines = "\n".join(manifest_copies)
    return textwrap.dedent(
        f"""
        # syntax=docker/dockerfile:1.7
        FROM {plan.base_image}
        WORKDIR /workspace
        {copy_lines}
        ENV PYTHONUNBUFFERED=1
        {manifest_commands}
        COPY . /workspace
        {source_commands}
        """
    ).strip() + "\n"


def _generated_java_maven_dockerfile(root: Path, plan: BuildPlan) -> str:
    manifest_only, after_copy = _split_manifest_only_java_commands([*plan.install_commands, *plan.build_commands])
    manifest_commands = "\n".join(_run_instruction(command) for command in manifest_only)
    source_commands = "\n".join(_run_instruction(command) for command in after_copy)
    manifest_copies = ["COPY pom.xml ./"]
    if (root / ".mvn").exists():
        manifest_copies.append("COPY .mvn ./.mvn")
    if (root / "mvnw").exists():
        manifest_copies.append("COPY mvnw ./")
    if (root / "mvnw.cmd").exists():
        manifest_copies.append("COPY mvnw.cmd ./")
    copy_lines = "\n".join(manifest_copies)
    return textwrap.dedent(
        f"""
        # syntax=docker/dockerfile:1.7
        FROM {plan.base_image}
        WORKDIR /workspace
        {copy_lines}
        ENV PYTHONUNBUFFERED=1
        {manifest_commands}
        COPY . /workspace
        {source_commands}
        """
    ).strip() + "\n"


def _can_layer_java_maven_project(root: Path, plan: BuildPlan) -> bool:
    if plan.language != "Java" or not (root / "pom.xml").exists():
        return False
    if (root / ".mvn").exists():
        return True
    return any(_is_maven_command(command) for command in [*plan.install_commands, *plan.build_commands])


def _can_layer_java_gradle_project(root: Path, plan: BuildPlan) -> bool:
    if plan.language != "Java" or not ((root / "build.gradle").exists() or (root / "build.gradle.kts").exists()):
        return False
    if (root / "gradle").exists() or (root / "gradlew").exists():
        return True
    return any(_is_gradle_command(command) for command in [*plan.install_commands, *plan.build_commands])


def _split_manifest_only_java_commands(commands: list[str]) -> tuple[list[str], list[str]]:
    manifest_only: list[str] = []
    after_copy: list[str] = []
    for command in commands:
        if _is_manifest_only_maven_command(command):
            manifest_only.append(command)
        else:
            after_copy.append(command)
    return manifest_only, after_copy


def _split_manifest_only_gradle_commands(commands: list[str]) -> tuple[list[str], list[str]]:
    manifest_only: list[str] = []
    after_copy: list[str] = []
    for command in commands:
        if _is_manifest_only_gradle_command(command):
            manifest_only.append(command)
        else:
            after_copy.append(command)
    return manifest_only, after_copy


def _run_instruction(command: str) -> str:
    return f"RUN {command}"


def _is_maven_command(command: str) -> bool:
    return re.search(r"(^|[;&|]\s*|\bcd\s+[^;&|]+\s+&&\s*)(?:\./mvnw|mvn)\b", command) is not None


def _is_gradle_command(command: str) -> bool:
    return re.search(r"(^|[;&|]\s*|\bcd\s+[^;&|]+\s+&&\s*)(?:\./gradlew|gradle)\b", command) is not None


def _is_manifest_only_maven_command(command: str) -> bool:
    if " cd " in f" {command} " or command.strip().startswith("cd "):
        return False
    lowered = command.lower()
    if not _is_maven_command(command):
        return False
    manifest_goals = (
        "dependency:go-offline",
        "dependency:resolve",
        "dependency:resolve-plugins",
        "org.codehaus.mojo:exec-maven-plugin",
        ":help",
    )
    return any(goal in lowered for goal in manifest_goals)


def _is_manifest_only_gradle_command(command: str) -> bool:
    if " cd " in f" {command} " or command.strip().startswith("cd "):
        return False
    lowered = command.lower()
    if not _is_gradle_command(command):
        return False
    return re.search(r"\bdependencies\b", lowered) is not None


def _resolve_base_image(image: str, language: str = "", framework: str | None = None, source: str = "detector") -> tuple[str, str]:
    if source == "sandbox_yaml":
        if image.startswith("aegisagent-"):
            return _resolve_aegisagent_image(image)
        return image, "Using image declared by sandbox.yaml."
    if source == "dockerfile":
        return image, ""
    if image.startswith("aegisagent-"):
        return _resolve_aegisagent_image(image)

    language_key = _language_key(language, framework)
    local = _first_existing(image_reserve.LOCAL_RESERVE_IMAGES.get(language_key, []))
    if local:
        return local, f"Using local reserve image {local} for {language_key}; requested image was {image}."
    if _image_exists(image):
        return image, "Using requested image because it already exists locally."
    fallback = next(iter(image_reserve.PUBLIC_FALLBACK_IMAGES.get(language_key, [])), None)
    if fallback:
        return fallback, f"No local reserve image was available for {language_key}; using public fallback {fallback} instead of requested image {image}."
    return image, "No language-specific reserve image was available; using requested image."


def _resolve_aegisagent_image(image: str) -> tuple[str, str]:
    if _image_exists(image):
        return image, "Using local enhanced AegisAgent image."
    fallback = _official_fallback(image)
    if fallback:
        return fallback, f"Enhanced image {image} is not built locally; fell back to official image {fallback}."
    return image, "Enhanced image was requested."


def _language_key(language: str, framework: str | None = None) -> str:
    lowered = f"{language} {framework or ''}".lower()
    if "python" in lowered:
        return "python"
    if "node" in lowered or "javascript" in lowered or "typescript" in lowered:
        return "node"
    if "go" in lowered or "golang" in lowered:
        return "go"
    if "rust" in lowered:
        return "rust"
    if "java" in lowered:
        return "java"
    if "shell" in lowered or "bash" in lowered:
        return "shell"
    return "custom"


def _first_existing(images: list[str]) -> str | None:
    for image in images:
        if _image_exists(image):
            return image
    return None


def _normalize_commands_for_image(commands: list[str], base_image: str) -> list[str]:
    normalized: list[str] = []
    for command in commands:
        rewritten = _rewrite_apt_install_to_apk(command) if _is_alpine_like_image(base_image) else _rewrite_apk_install_to_apt(command)
        if rewritten:
            normalized.append(rewritten)
    return normalized


def _is_alpine_like_image(image: str) -> bool:
    return "alpine" in image or image.startswith("bash:")


def _rewrite_apt_install_to_apk(command: str) -> str | None:
    cleaned = " ".join(command.replace("\\", " ").split())
    if cleaned in {"apt-get update", "apt update"}:
        return None
    match = re.search(r"\bapt(?:-get)?\s+install\b(?P<args>.*)", cleaned)
    if not match:
        return command
    args = [
        item
        for item in match.group("args").split()
        if item
        and not item.startswith("-")
        and item not in {"sudo", "&&", "apt-get", "apt", "update", "install"}
    ]
    if "ca-certificates" not in args:
        args.append("ca-certificates")
    return f"apk add --no-cache {' '.join(args)}"


def _rewrite_apk_install_to_apt(command: str) -> str | None:
    cleaned = " ".join(command.replace("\\", " ").split())
    match = re.search(r"\bapk\s+add\b(?P<args>.*)", cleaned)
    if not match:
        return command
    args = [item for item in match.group("args").split() if item and not item.startswith("-") and item not in {"apk", "add"}]
    if not args:
        return None
    return f"apt-get update && apt-get install -y --no-install-recommends {' '.join(args)}"


def _official_fallback(image: str) -> str | None:
    if image.startswith("aegisagent-python:"):
        return _public_fallback("python")
    if image.startswith("aegisagent-node:"):
        return _public_fallback("node")
    if image.startswith("aegisagent-go:"):
        return _public_fallback("go")
    if image.startswith("aegisagent-rust:"):
        return _public_fallback("rust")
    if image.startswith("aegisagent-java:"):
        return _public_fallback("java")
    if image.startswith("aegisagent-universal:"):
        return _public_fallback("custom")
    return None


def _public_fallback(language_key: str) -> str | None:
    return next(iter(image_reserve.PUBLIC_FALLBACK_IMAGES.get(language_key, [])), None)


def _build_project_dockerfile(root: Path, plan: BuildPlan, options: BuildOptions, started: float) -> BuildResult:
    if options.cache_policy == "use" and _image_exists(plan.cache_image):
        return BuildResult(status="cached", cache_hit=True, image=plan.cache_image, duration_seconds=time.time() - started)
    command = ["docker", "build", "--progress=plain"]
    if options.cache_policy == "rebuild":
        command.append("--no-cache")
    command.extend(["-t", plan.cache_image, "."])
    try:
        proc = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    except subprocess.TimeoutExpired as exc:
        log = {"step": "docker_build", "command": command, "returncode": -1, "stdout": _tail(exc.stdout), "stderr": f"Timed out after {exc.timeout}s"}
        failure_class, reason, fix = classify_build_failure(log["stderr"])
        return BuildResult(status="failed", logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    log = {"step": "docker_build", "command": command, "returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-12000:]}
    if proc.returncode != 0:
        failure_class, reason, fix = classify_build_failure(f"{proc.stdout}\n{proc.stderr}")
        return BuildResult(status="failed", logs=[log], duration_seconds=time.time() - started, failure_stage="docker_build", failure_class=failure_class, human_reason=reason, suggested_fix=fix)
    _prune_cache(keep_image=plan.cache_image)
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
        "install": plan.install_commands,
        "build": plan.build_commands,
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


def _prune_cache(keep_image: str | None = None) -> None:
    proc = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}} {{.CreatedAt}}"], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return
    images = [line.split()[0] for line in proc.stdout.splitlines() if line.startswith(f"{CACHE_PREFIX}:")]
    for image in images[CACHE_KEEP:]:
        if image == keep_image:
            continue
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


def _tail(value: Any, limit: int = 12000) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value)[-limit:]
