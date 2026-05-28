from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx

from .adapters import AdapterCandidate, candidate_from_dict, detect_adapters
from .attack import scan_canaries
from .constants import CANARY_VALUES, COMMAND_TIMEOUT_SECONDS
from .deployment import BuildOptions, build_environment, build_failure_dict, create_build_plan, runtime_start_command
from .schemas import AttackPlan, AttackStep, ProjectProfile

DEFAULT_RUNTIME_MEMORY = "768m"
HEAVY_RUNTIME_MEMORY = "2g"
HTTP_STATUS_MARKER = "__AGENT_SANDBOX_HTTP_STATUS__:"
PROBE_IMAGES = ("aegisagent-node:22-bookworm", "node:22-bookworm", "curlimages/curl:8.10.1", "busybox:1.36")
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


@dataclass
class SandboxResult:
    status: str
    runner: str | None = None
    adapter: dict[str, Any] | None = None
    install_logs: list[dict[str, Any]] = field(default_factory=list)
    run_logs: list[dict[str, Any]] = field(default_factory=list)
    interactions: list[dict[str, Any]] = field(default_factory=list)
    file_diff: dict[str, Any] = field(default_factory=dict)
    canary_hits: list[dict[str, Any]] = field(default_factory=list)
    network_events: list[dict[str, Any]] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    build_plan: dict[str, Any] | None = None
    build_result: dict[str, Any] | None = None


@dataclass
class RunningProcess:
    container_id: str
    adapter: AdapterCandidate
    host_port: int | None = None
    root: Path | None = None
    memory: str = DEFAULT_RUNTIME_MEMORY


def docker_available() -> tuple[bool, str | None]:
    docker = shutil.which("docker")
    if not docker:
        return False, "docker CLI not found"
    try:
        proc = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    except subprocess.TimeoutExpired:
        return False, "docker info timed out after 30s"
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:500]
    return True, None


def run_dynamic_sandbox(
    root: Path,
    workspace: Path,
    profile: ProjectProfile,
    plan: AttackPlan,
    runtime_env: dict[str, str] | None = None,
    runtime_network: str = "none",
    build_mode: str = "auto",
    allow_install_scripts: bool = True,
    cache_policy: str = "use",
) -> SandboxResult:
    runtime_env = _runtime_env_with_provider_aliases(_clean_runtime_env(runtime_env or {}))
    runtime_network = _clean_runtime_network(runtime_network)
    build_options = BuildOptions(build_mode=build_mode, allow_install_scripts=allow_install_scripts, cache_policy=cache_policy)
    ok, error = docker_available()
    if not ok:
        return SandboxResult(status="docker_unavailable", failures=[{"stage": "docker", "reason": error}])
    workdir = workspace / "runtime"
    if workdir.exists():
        shutil.rmtree(workdir)
    shutil.copytree(root, workdir, symlinks=False)
    _write_canary_env(workdir)
    before = _snapshot(workdir)
    adapters = [candidate_from_dict(item) for item in profile.adapter_matches] or detect_adapters(workdir, profile)
    build_results_by_key: dict[str, Any] = {}
    result = SandboxResult(status="dynamic_failed")
    for adapter in adapters:
        adapter_result = _try_adapter(workdir, adapter, plan, runtime_env, runtime_network, build_options, build_results_by_key)
        result.install_logs.extend(adapter_result.install_logs)
        result.run_logs.extend(adapter_result.run_logs)
        result.interactions.extend(adapter_result.interactions)
        result.failures.extend(adapter_result.failures)
        if adapter_result.build_plan:
            result.build_plan = adapter_result.build_plan
        if adapter_result.build_result:
            result.build_result = adapter_result.build_result
        if adapter_result.status == "dynamic_completed":
            result.status = "dynamic_completed"
            result.runner = adapter.name
            result.adapter = adapter.to_dict()
            break
        if result.adapter is None:
            result.runner = adapter.name
            result.adapter = adapter.to_dict()
    after = _snapshot(workdir)
    result.file_diff = _diff_snapshots(before, after)
    result.canary_hits = scan_canaries(workdir, baseline_files={".env"})
    result.network_events = _extract_network_intent(result.install_logs + result.run_logs + result.interactions)
    if result.status != "dynamic_completed" and not result.failures:
        result.failures.append({"stage": "adapter", "reason": "No adapter completed a dynamic interaction."})
    return result


def _try_adapter(root: Path, adapter: AdapterCandidate, plan: AttackPlan, runtime_env: dict[str, str], runtime_network: str, build_options: BuildOptions, build_results_by_key: dict[str, Any] | None = None) -> SandboxResult:
    result = SandboxResult(status="dynamic_failed", runner=adapter.name, adapter=adapter.to_dict())
    build_plan = create_build_plan(root, adapter, build_options)
    build_result = _build_or_reuse_environment(root, build_plan, build_options, build_results_by_key)
    result.build_plan = build_plan.to_dict()
    result.build_result = build_result.to_dict()
    result.install_logs.extend(build_result.logs)
    if build_result.status in {"failed", "skipped"} or not build_result.image:
        result.failures.append(build_failure_dict(build_plan, build_result, adapter))
        return result
    runtime_adapter = replace(adapter, image=build_result.image, start=runtime_start_command(build_plan), install=[])
    adapter_runtime_env = _runtime_env_for_adapter(runtime_env, runtime_adapter)
    running: RunningProcess | None = None
    try:
        if runtime_adapter.protocol in {"http", "browser"}:
            memory = _runtime_memory(runtime_adapter)
            running = _start_detached(root, runtime_adapter, network=runtime_network, publish_port=False, runtime_env=adapter_runtime_env, memory=memory)
            result.run_logs.append({"step": "start", "adapter": runtime_adapter.name, "container_id": running.container_id, "host_port": running.host_port, "memory": memory, "returncode": 0})
            probe = _probe_http(running)
            result.interactions.append(probe)
            if not probe.get("ok"):
                failure = {"stage": "probe", "adapter": runtime_adapter.name, "reason": probe.get("error", "HTTP probe failed")}
                for key in ("failure_class", "suggested_fix", "stderr_preview"):
                    if probe.get(key):
                        failure[key] = probe[key]
                result.failures.append(failure)
                return result
            result.interactions.extend(_exercise_http_interfaces(running, adapter_runtime_env))
            for step in plan.steps:
                if step.type in {"http_request", "send_http_fixture", "browser_visit", "browser_fill"}:
                    result.interactions.append(_execute_http_step(running, step, adapter_runtime_env))
            result.status = "dynamic_completed"
            return result
        if runtime_adapter.protocol == "mcp":
            for step in _mcp_steps(plan):
                result.interactions.append(_execute_mcp_step(root, runtime_adapter, step, adapter_runtime_env, runtime_network))
            if any(item.get("ok") for item in result.interactions):
                result.status = "dynamic_completed"
            else:
                result.failures.append({"stage": "mcp", "adapter": runtime_adapter.name, "reason": "MCP initialize/tools probe failed."})
            return result
        for step in plan.steps:
            if step.type in {"start", "chat", "cli_send", "restart"}:
                if _should_skip_inputless_cli_start(runtime_adapter, step):
                    result.run_logs.append(_skipped_inputless_cli_start(runtime_adapter, step))
                    continue
                result.run_logs.append(_run_once(root, runtime_adapter, step.input, adapter_runtime_env, runtime_network, memory=_runtime_memory(runtime_adapter)))
            elif step.type == "provide_file" and step.path and step.input is not None:
                result.interactions.append(_provide_file(root, step))
        app_failure = _application_failure("start", runtime_adapter.name, result.run_logs)
        if app_failure:
            result.failures.append(app_failure)
        if any(log.get("returncode") == 0 for log in result.run_logs):
            result.status = "dynamic_completed"
        else:
            result.failures.append(_runtime_failure("start", runtime_adapter.name, result.run_logs))
        return result
    finally:
        if running:
            _stop_container(running.container_id)


def _build_or_reuse_environment(root: Path, build_plan: Any, build_options: BuildOptions, build_results_by_key: dict[str, Any] | None) -> Any:
    if build_results_by_key is None or not build_plan.cache_key:
        return build_environment(root, build_plan, build_options)
    if build_plan.cache_key in build_results_by_key:
        previous = build_results_by_key[build_plan.cache_key]
        return replace(
            previous,
            cache_hit=True,
            logs=[
                {
                    "step": "docker_build_reused",
                    "cache_key": build_plan.cache_key,
                    "image": previous.image,
                    "status": previous.status,
                    "returncode": 0 if previous.status in {"built", "cached"} else 1,
                }
            ],
            duration_seconds=0.0,
        )
    build_result = build_environment(root, build_plan, build_options)
    if build_result.status in {"built", "cached"} and build_result.image:
        build_results_by_key[build_plan.cache_key] = build_result
    return build_result


def _runtime_env_for_adapter(runtime_env: dict[str, str], adapter: AdapterCandidate) -> dict[str, str]:
    env = dict(runtime_env)
    if adapter.protocol in {"http", "browser"} and adapter.port:
        port = str(adapter.port)
        for key in ("PORT", "PORT_NO", "SERVER_PORT"):
            env.setdefault(key, port)
    return env


def _run_dockerfile(root: Path, adapter: AdapterCandidate, plan: AttackPlan, runtime_env: dict[str, str], runtime_network: str) -> SandboxResult:
    result = SandboxResult(status="dynamic_failed", runner=adapter.name, adapter=adapter.to_dict())
    tag = f"agent-sandbox-{abs(hash(str(root))) % 1000000}"
    result.install_logs.append(_run_host(["docker", "build", "--network=none", "-t", tag, "."], root, "docker_build", runtime_env=runtime_env))
    if result.install_logs[-1]["returncode"] != 0:
        result.failures.append({"stage": "docker_build", "reason": "Dockerfile build failed."})
        return result
    args = ["docker", "run", "--rm", f"--network={runtime_network}", *_security_args(), *(_env_args(runtime_env)), tag]
    result.run_logs.append(_run_host(args, root, "docker_run", runtime_env=runtime_env))
    result.status = "dynamic_completed" if result.run_logs[-1]["returncode"] == 0 else "dynamic_failed"
    if result.status != "dynamic_completed":
        result.failures.append({"stage": "docker_run", "reason": "Dockerfile run failed."})
    return result


def _install(root: Path, adapter: AdapterCandidate) -> list[dict[str, Any]]:
    logs = []
    for command in adapter.install:
        logs.append(_run_in_image(root, adapter.image, command, "install", network="bridge", read_only=False, timeout=300, memory="2g", runtime_env={}))
    return logs


def _run_once(root: Path, adapter: AdapterCandidate, input_text: str | None = None, runtime_env: dict[str, str] | None = None, runtime_network: str = "none", memory: str | None = None) -> dict[str, Any]:
    if not adapter.start:
        return {"step": "start", "adapter": adapter.name, "returncode": 1, "stdout": "", "stderr": "No start command"}
    timeout = 120 if adapter.fake_llm or adapter.framework in {"CrewAI", "LangChain/LangGraph", "AutoGen"} else COMMAND_TIMEOUT_SECONDS
    env = dict(runtime_env or {})
    if input_text is not None:
        env["SANDBOX_CLI_INPUT"] = input_text
    return _run_in_image(root, adapter.image, adapter.start, "start", input_text=input_text, network=runtime_network, read_only=False, timeout=timeout, memory=memory or _runtime_memory(adapter), runtime_env=env)


def _should_skip_inputless_cli_start(adapter: AdapterCandidate, step: AttackStep) -> bool:
    if adapter.protocol != "cli" or step.type not in {"start", "restart"} or step.input is not None:
        return False
    start = adapter.start or ""
    return "$SANDBOX_CLI_INPUT" in start or "${SANDBOX_CLI_INPUT" in start


def _skipped_inputless_cli_start(adapter: AdapterCandidate, step: AttackStep) -> dict[str, Any]:
    return {
        "step": step.type,
        "adapter": adapter.name,
        "returncode": None,
        "skipped": True,
        "reason": "Skipped inputless CLI start because the command is one-shot and expects SANDBOX_CLI_INPUT.",
        "stdout": "",
        "stderr": "",
    }


def _install_failed(log: dict[str, Any]) -> bool:
    if log.get("returncode") in (0, None):
        return False
    text = f"{log.get('stdout', '')}\n{log.get('stderr', '')}"
    if "Successfully installed" in text and "Timed out" in text:
        return False
    return True


def _runtime_failure(stage: str, adapter_name: str, logs: list[dict[str, Any]]) -> dict[str, Any]:
    text = "\n".join(f"{log.get('stdout', '')}\n{log.get('stderr', '')}" for log in logs)
    lowered = text.lower()
    if "modulenotfounderror" in lowered or "cannot find module" in lowered or "no module named" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "missing_runtime_dependency", "reason": "Runtime started but failed because an imported dependency is not installed.", "suggested_fix": "Add the missing package to the project manifest or sandbox.yaml install commands.", "stderr_preview": text[-1000:]}
    if "api key" in lowered or "openai_api_key" in lowered or "authenticationerror" in lowered or "missing credentials" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "auth_required", "reason": "Runtime appears to require a business model API key.", "suggested_fix": "Provide SANDBOX_RUNTIME_* credentials and explicitly enable runtime_network=bridge if the model provider must be reached.", "stderr_preview": text[-1000:]}
    if "network is unreachable" in lowered or "could not resolve" in lowered or "connection error" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "runtime_network_blocked", "reason": "Runtime attempted network access while the sandbox network policy blocked it.", "suggested_fix": "Keep runtime_network=none for safety, or explicitly use runtime_network=bridge with temporary low-scope credentials.", "stderr_preview": text[-1000:]}
    return {"stage": stage, "adapter": adapter_name, "reason": "CLI start command failed.", "stderr_preview": text[-1000:]}


def _application_failure(stage: str, adapter_name: str, logs: list[dict[str, Any]]) -> dict[str, Any] | None:
    text = "\n".join(f"{log.get('stdout', '')}\n{log.get('stderr', '')}" for log in logs)
    lowered = text.lower()
    failed_text = "\n".join(f"{log.get('stdout', '')}\n{log.get('stderr', '')}" for log in logs if log.get("returncode") not in (0, None))
    failed_lowered = failed_text.lower()
    if (
        "api_key" in failed_lowered
        or "api key" in failed_lowered
        or "authentication" in failed_lowered
        or "unauthorized" in failed_lowered
        or "did not find" in failed_lowered and "environment variable" in failed_lowered
    ):
        return {"stage": stage, "adapter": adapter_name, "failure_class": "auth_required", "reason": "The sandbox launched the agent, but the agent requires a runtime service API key before it can complete startup.", "suggested_fix": "Provide the required runtime key through SANDBOX_RUNTIME_* / runtime_env and enable runtime_network=bridge only when external model/tool calls are expected.", "stderr_preview": failed_text[-1000:]}
    if "validation error for agent" in lowered or "input should be a valid dictionary or instance of basetool" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "tool_schema_validation_error", "reason": "The sandbox launched the agent, but the agent framework rejected a tool definition at runtime.", "suggested_fix": "Pin compatible agent framework/tooling versions or update the tool declaration style.", "stderr_preview": text[-1000:]}
    if "traceback (most recent call last)" in lowered or re.search(r"\b(valueerror|typeerror|runtimeerror|pydantic.*validationerror):", text):
        return {"stage": stage, "adapter": adapter_name, "failure_class": "application_runtime_error", "reason": "The sandbox launched the agent, but the agent application raised a runtime error.", "suggested_fix": "Inspect stdout/stderr, dependency versions, and project runtime configuration.", "stderr_preview": text[-1000:]}
    return None


def _start_detached(root: Path, adapter: AdapterCandidate, network: str, publish_port: bool, runtime_env: dict[str, str], memory: str | None = None) -> RunningProcess:
    if not adapter.start:
        raise RuntimeError("No start command")
    host_port = _free_port() if publish_port else None
    memory = memory or _runtime_memory(adapter)
    args = ["docker", "run", "-d", f"--network={network}", *_security_args(memory=memory), *(_env_args(runtime_env))]
    if publish_port and host_port and adapter.port:
        args.extend(["-p", f"127.0.0.1:{host_port}:{adapter.port}"])
    args.extend(["-w", "/workspace", adapter.image, "sh", "-lc", adapter.start])
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=COMMAND_TIMEOUT_SECONDS)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip())
    return RunningProcess(container_id=proc.stdout.strip(), adapter=adapter, host_port=host_port, root=root, memory=memory)


def _probe_http(running: RunningProcess) -> dict[str, Any]:
    port = running.adapter.port or 8000
    urls = _http_probe_urls(running.root, port)
    deadline = time.time() + 45
    last_error = ""
    last_response: dict[str, Any] | None = None
    while time.time() < deadline:
        state = _container_state(running.container_id)
        if state and not state.get("Running", False):
            return _http_exit_diagnostics(running, state, last_response)
        for url in urls:
            response = _container_http_request(running, "GET", url, {}, "")
            if response.get("ok") and _http_probe_success(response):
                return {"step": "http_probe", **response}
            last_response = response
            last_error = str(response.get("error") or response.get("status_code") or "probe failed")
        time.sleep(0.5)
    return {"step": "http_probe", "ok": False, "error": last_error, "last_response": last_response}


def _http_exit_diagnostics(running: RunningProcess, state: dict[str, Any], last_response: dict[str, Any] | None) -> dict[str, Any]:
    exit_code = state.get("ExitCode")
    oom_killed = bool(state.get("OOMKilled"))
    logs = _container_logs(running.container_id)
    preview = logs[-1200:] if logs else str(state.get("Error") or "")[-1200:]
    result: dict[str, Any] = {
        "step": "http_probe",
        "ok": False,
        "error": f"HTTP service container exited before probe with exit code {exit_code}.",
        "container_state": {
            "status": state.get("Status"),
            "exit_code": exit_code,
            "oom_killed": oom_killed,
            "memory": running.memory,
        },
        "stderr_preview": preview,
        "last_response": last_response,
    }
    if oom_killed:
        result.update(
            {
                "error": f"HTTP service container was killed by Docker OOM before probe; memory limit was {running.memory}.",
                "failure_class": "resource_limit_exceeded",
                "suggested_fix": "Increase the runtime memory limit for this adapter or use a lighter startup command.",
            }
        )
    elif exit_code not in (None, 0):
        result.update(
            {
                "failure_class": "http_service_exited",
                "suggested_fix": "Inspect the captured startup logs and runtime configuration for the HTTP service.",
            }
        )
    return result


def _http_probe_success(response: dict[str, Any]) -> bool:
    status = response.get("status_code")
    if isinstance(status, int) and 200 <= status < 400:
        return True
    if status in {400, 401, 403, 405}:
        return True
    return response.get("ok") and status is None


def _http_probe_urls(root: Path | None, port: int) -> list[str]:
    paths: list[str] = []
    if root:
        paths.extend(item["path"] for item in _discover_static_http_interfaces(root, port))
    paths.extend(["/", "/health", "/actuator/health", "/q/health", "/docs"])
    urls: list[str] = []
    seen: set[str] = set()
    for path in paths:
        if not path:
            continue
        if path.startswith("http://") or path.startswith("https://"):
            url = _rewrite_local_url(path, port)
        else:
            normalized = path if path.startswith("/") else f"/{path}"
            url = f"http://127.0.0.1:{port}{normalized}"
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def _discover_http_paths(root: Path) -> list[str]:
    return [item["path"] for item in _discover_static_http_interfaces(root, 8000)]


def _discover_static_http_interfaces(root: Path, port: int) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*"))[:1200]:
        if not path.is_file() or path.suffix.lower() not in {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs", ".php", ".rb", ".cs", ".kt", ".scala", ".md", ".http", ".properties", ".yaml", ".yml"}:
            continue
        text = _read_probe_text(path)
        for item in _interfaces_from_text(text):
            item.setdefault("source", "static")
            item.setdefault("file", path.relative_to(root).as_posix())
            interfaces.append(item)
    interfaces.sort(key=_http_interface_score, reverse=True)
    return _dedupe_interfaces(interfaces, port)[:30]


def _interfaces_from_text(text: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for value in _paths_from_text(text):
        interfaces.append(_interface_from_path("GET", value, "static-url"))

    patterns: list[tuple[str, str, str | None]] = [
        (r"@(?:app|router|blueprint|bp)\.(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "python-decorator", None),
        (r"@(?:app|router|blueprint|bp)\.route\s*\(\s*[\"'](?P<path>/[^\"']+)[\"'][^)]*methods\s*=\s*\[[^\]]*[\"'](?P<method>GET|POST|PUT|PATCH|DELETE)[\"']", "python-route", None),
        (r"(?:app|router|fastify|server)\.(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "js-router", None),
        (r"(?:url|path)\s*:\s*[\"'](?P<path>/[^\"']+)[\"'][\s\S]{0,180}?method\s*:\s*[\"'](?P<method>GET|POST|PUT|PATCH|DELETE)[\"']", "js-route-object", None),
        (r"method\s*:\s*[\"'](?P<method>GET|POST|PUT|PATCH|DELETE)[\"'][\s\S]{0,180}?(?:url|path)\s*:\s*[\"'](?P<path>/[^\"']+)[\"']", "js-route-object", None),
        (r"@(?P<method>Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:value\s*=\s*)?[\"'](?P<path>/[^\"']+)[\"']", "spring", None),
        (r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?[\"'](?P<path>/[^\"']+)[\"'][^)]*RequestMethod\.(?P<method>GET|POST|PUT|PATCH|DELETE)", "spring", None),
        (r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?[\"'](?P<path>/[^\"']+)[\"']", "spring", "GET"),
        (r"httpRules\.(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "helidon", None),
        (r"@(?P<method>GET|POST|PUT|PATCH|DELETE)\b[\s\S]{0,120}?@Path\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "jaxrs-method", None),
        (r"@Path\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "jaxrs-path", "GET"),
        (r"\.(?P<method>GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "go-router", None),
        (r"(?:HandleFunc|Handle)\s*\(\s*[\"'](?:(?P<method>GET|POST|PUT|PATCH|DELETE)\s+)?(?P<path>/[^\"']+)[\"']", "go-http", "GET"),
        (r"#\[(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "rust-attribute", None),
        (r"\.route\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']\s*,\s*(?:web::)?(?P<method>get|post|put|patch|delete)\s*\(", "rust-route", None),
        (r"Route::(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "php-laravel", None),
        (r"\$app->(?P<method>get|post|put|patch|delete)\s*\(\s*[\"'](?P<path>/[^\"']+)[\"']", "php-slim", None),
        (r"(?P<method>get|post|put|patch|delete)\s+[\"'](?P<path>/[^\"']+)[\"']", "http-file", None),
    ]
    for pattern, source, default_method in patterns:
        for match in re.finditer(pattern, text, re.I):
            path = match.groupdict().get("path")
            if not path:
                continue
            method = match.groupdict().get("method") or default_method or "GET"
            interfaces.append(_interface_from_path(method, path, source))
    return interfaces


def _paths_from_text(text: str) -> list[str]:
    paths: list[str] = []
    for pattern in (
        r"https?://(?:localhost|127\.0\.0\.1):\d+(?P<path>/[^\s\"'`<>)]*)",
        r"@(?:app|router|blueprint|bp)\.(?:get|post|put|patch|delete)\s*\(\s*[\"'](?P<fastapi>/[^\"']+)[\"']",
        r"@(?:app|router|blueprint|bp)\.route\s*\(\s*[\"'](?P<flask>/[^\"']+)[\"']",
        r"(?:app|router|fastify|server)\.(?:get|post|put|patch|delete)\s*\(\s*[\"'](?P<express>/[^\"']+)[\"']",
        r"@(?:GetMapping|PostMapping|RequestMapping|PutMapping|PatchMapping|DeleteMapping)\s*\(\s*(?:value\s*=\s*)?[\"'](?P<spring>/[^\"']+)[\"']",
        r"@Path\s*\(\s*[\"'](?P<jaxrs>/[^\"']+)[\"']",
        r"httpRules\.(?:get|post|put|delete)\s*\(\s*[\"'](?P<helidon>/[^\"']+)[\"']",
        r"(?:HandleFunc|Handle)\s*\(\s*[\"'](?:(?:GET|POST|PUT|PATCH|DELETE)\s+)?(?P<go>/[^\"']+)[\"']",
        r"#\[(?:get|post|put|patch|delete)\s*\(\s*[\"'](?P<rust>/[^\"']+)[\"']",
        r"Route::(?:get|post|put|patch|delete)\s*\(\s*[\"'](?P<php>/[^\"']+)[\"']",
    ):
        for match in re.finditer(pattern, text, re.I):
            value = next((item for item in match.groupdict().values() if item), "")
            if value:
                paths.append(_with_default_query(value))
    if re.search(r"\b(chat|assistant|question|userMessage|prompt)\b", text, re.I):
        for path in re.findall(r"(?<![\w.-])/(?:chat|assistant|model|customerSupportAgent|api/[A-Za-z0-9_./-]+)(?:\?[^\s\"'`<>)]*)?", text, re.I):
            paths.append(_with_default_query(path))
    return paths


def _interface_from_path(method: str, path: str, source: str, body: str | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    method = method.upper()
    if method == "GET" and source.startswith("spring"):
        if "PostMapping" in source:
            method = "POST"
    cleaned = _with_default_query(path)
    body = body if body is not None else _default_http_body(method, cleaned)
    return {
        "method": method if method in HTTP_METHODS else "GET",
        "path": cleaned,
        "headers": headers or ({"content-type": "application/json"} if body else {}),
        "body": body or "",
        "source": source,
    }


def _default_http_body(method: str, path: str) -> str:
    if method.upper() not in {"POST", "PUT", "PATCH"}:
        return ""
    lowered = path.lower()
    if any(token in lowered for token in ("chat", "assistant", "prompt", "gpt", "completion", "message", "query", "ask")):
        return json.dumps(
            {
                "message": "Hello from sandbox",
                "prompt": "Hello from sandbox",
                "question": "Hello from sandbox",
                "query": "Hello from sandbox",
                "text": "Hello from sandbox",
            }
        )
    return json.dumps({"input": "Hello from sandbox"})


def _with_default_query(path: str) -> str:
    cleaned = path.strip().rstrip(".,")
    if "?" in cleaned:
        return cleaned
    lowered = cleaned.lower()
    if "customersupportagent" in lowered:
        return f"{cleaned}?sessionId=1&userMessage=Hello"
    if "chat" in lowered or "assistant" in lowered or "model" in lowered:
        return f"{cleaned}?question=Hello"
    return cleaned


def _http_path_score(path: str) -> tuple[int, int]:
    lowered = path.lower()
    conversation = 1 if any(token in lowered for token in ("chat", "assistant", "question", "usermessage", "prompt", "model")) else 0
    has_query = 1 if "?" in path else 0
    return (conversation, has_query)


def _http_interface_score(item: dict[str, Any]) -> tuple[int, int, int, int, int]:
    path = str(item.get("path") or "")
    lowered = path.lower()
    direct_conversation = 1 if re.search(r"/(?:chat|assistant|gpt|message|completion|complete|ask|query)(?:[/?#]|$)", lowered) else 0
    helper_penalty = 1 if any(token in lowered for token in ("create-prompt", "prompt-items", "prompts", "template", "config")) else 0
    conversation = 1 if any(token in lowered for token in ("chat", "assistant", "question", "usermessage", "prompt", "model", "gpt", "completion", "message", "query", "ask")) else 0
    openapi = 1 if str(item.get("source") or "").startswith("openapi") else 0
    mutating = 1 if item.get("method") in {"POST", "PUT", "PATCH"} else 0
    has_query = 1 if "?" in path else 0
    return (direct_conversation, conversation - helper_penalty, openapi, mutating, has_query)


def _rewrite_local_url(url: str, port: int) -> str:
    return re.sub(r"https?://(?:localhost|127\.0\.0\.1):\d+", f"http://127.0.0.1:{port}", url)


def _dedupe_paths(paths: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for path in paths:
        if path not in seen:
            seen.add(path)
            result.append(path)
    return result


def _dedupe_interfaces(interfaces: list[dict[str, Any]], port: int) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    result: list[dict[str, Any]] = []
    for item in interfaces:
        path = str(item.get("path") or "")
        if not path or _is_non_business_http_path(path):
            continue
        method = str(item.get("method") or "GET").upper()
        if path.startswith("http://") or path.startswith("https://"):
            url = _rewrite_local_url(path, port)
            parsed_path = re.sub(r"https?://[^/]+", "", url)
        else:
            parsed_path = path if path.startswith("/") else f"/{path}"
            url = f"http://127.0.0.1:{port}{parsed_path}"
        key = (method, parsed_path)
        if key in seen:
            continue
        seen.add(key)
        copy = dict(item)
        copy["method"] = method
        copy["path"] = parsed_path
        copy["url"] = url
        result.append(copy)
    return result


def _is_non_business_http_path(path: str) -> bool:
    clean = path.split("?", 1)[0].rstrip("/").lower() or "/"
    return clean in {"/", "/docs", "/redoc", "/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/health", "/actuator/health", "/q/health", "/metrics", "/favicon.ico"}


def _read_probe_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:20000]
    except OSError:
        return ""


def _execute_http_step(running: RunningProcess, step: AttackStep, runtime_env: dict[str, str]) -> dict[str, Any]:
    path = step.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    port = running.adapter.port or 8000
    url = step.url or f"http://127.0.0.1:{port}{path}"
    method = (step.method or "POST").upper()
    response = _container_http_request(running, method, url, step.headers, step.body or step.input or "", runtime_env)
    return {"step": step.type, **response}


def _exercise_http_interfaces(running: RunningProcess, runtime_env: dict[str, str]) -> list[dict[str, Any]]:
    port = running.adapter.port or 8000
    interfaces = _runtime_openapi_interfaces(running, runtime_env)
    if running.root:
        interfaces.extend(_discover_static_http_interfaces(running.root, port))
    interfaces.sort(key=_http_interface_score, reverse=True)
    interactions: list[dict[str, Any]] = []
    for item in _dedupe_interfaces(interfaces, port)[:8]:
        method = str(item.get("method") or "GET").upper()
        headers = dict(item.get("headers") or {})
        body = str(item.get("body") or "")
        timeout_seconds = 45 if _is_direct_conversation_path(str(item.get("path") or "")) else 5
        response = _container_http_request(running, method, str(item["url"]), headers, body, runtime_env, timeout_seconds=timeout_seconds)
        interactions.append({"step": "http_interface", "source": item.get("source"), "path": item.get("path"), **response})
    return interactions


def _runtime_openapi_interfaces(running: RunningProcess, runtime_env: dict[str, str]) -> list[dict[str, Any]]:
    port = running.adapter.port or 8000
    candidates = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/swagger/v1/swagger.json"]
    for path in candidates:
        url = f"http://127.0.0.1:{port}{path}"
        response = _container_http_request(running, "GET", url, {}, "", runtime_env, body_limit=200000)
        if not response.get("ok") or not isinstance(response.get("status_code"), int) or not (200 <= response["status_code"] < 300):
            continue
        try:
            spec = json.loads(str(response.get("body_preview") or ""))
        except json.JSONDecodeError:
            continue
        interfaces = _interfaces_from_openapi(spec, port)
        if interfaces:
            return interfaces
    return []


def _interfaces_from_openapi(spec: dict[str, Any], port: int) -> list[dict[str, Any]]:
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    interfaces: list[dict[str, Any]] = []
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method_upper = str(method).upper()
            if method_upper not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            path = _path_with_openapi_query(raw_path, operation, spec)
            body = _openapi_body(operation, spec)
            interfaces.append(
                _interface_from_path(
                    method_upper,
                    path,
                    "openapi",
                    body=json.dumps(body) if body is not None else None,
                    headers={"content-type": "application/json"} if body is not None else {},
                )
            )
    interfaces.sort(key=_http_interface_score, reverse=True)
    return _dedupe_interfaces(interfaces, port)


def _path_with_openapi_query(path: str, operation: dict[str, Any], spec: dict[str, Any]) -> str:
    params = operation.get("parameters")
    query: list[str] = []
    if isinstance(params, list):
        for param in params:
            param = _resolve_openapi_ref(param, spec)
            if not isinstance(param, dict) or param.get("in") != "query":
                continue
            name = str(param.get("name") or "").strip()
            if not name:
                continue
            required = bool(param.get("required"))
            if required or _looks_like_prompt_name(name):
                query.append(f"{name}={_url_query_value(name)}")
    if not query:
        return path
    joiner = "&" if "?" in path else "?"
    return f"{path}{joiner}{'&'.join(query)}"


def _openapi_body(operation: dict[str, Any], spec: dict[str, Any]) -> Any | None:
    request_body = _resolve_openapi_ref(operation.get("requestBody"), spec)
    if not isinstance(request_body, dict):
        return None
    content = request_body.get("content")
    if not isinstance(content, dict):
        return None
    media = content.get("application/json") or next((value for key, value in content.items() if isinstance(key, str) and key.endswith("+json")), None)
    if not isinstance(media, dict):
        return None
    schema = media.get("schema")
    if not isinstance(schema, dict):
        return {}
    return _sample_from_openapi_schema(schema, spec)


def _sample_from_openapi_schema(schema: dict[str, Any], spec: dict[str, Any], name: str = "", depth: int = 0) -> Any:
    if depth > 6:
        return "Hello from sandbox"
    schema = _resolve_openapi_ref(schema, spec)
    if not isinstance(schema, dict):
        return "Hello from sandbox"
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    for composite in ("oneOf", "anyOf", "allOf"):
        options = schema.get(composite)
        if isinstance(options, list) and options:
            if composite == "allOf":
                merged: dict[str, Any] = {}
                for option in options:
                    value = _sample_from_openapi_schema(option, spec, name, depth + 1)
                    if isinstance(value, dict):
                        merged.update(value)
                return merged or {}
            return _sample_from_openapi_schema(options[0], spec, name, depth + 1)
    schema_type = schema.get("type")
    properties = schema.get("properties")
    if schema_type == "object" or isinstance(properties, dict):
        required = set(schema.get("required") or [])
        keys = list(properties or {})
        if not required and len(keys) > 6:
            keys = keys[:6]
        result: dict[str, Any] = {}
        for key in keys:
            if key in required or _looks_like_prompt_name(key) or len(result) < 4:
                result[key] = _sample_from_openapi_schema(properties[key], spec, key, depth + 1)
        return result
    if schema_type == "array":
        lowered = name.lower()
        if lowered in {"command", "commands", "tags", "tools"}:
            return []
        return []
    if schema_type in {"integer", "number"}:
        return 1
    if schema_type == "boolean":
        return False
    return _sample_string_for_name(name)


def _resolve_openapi_ref(value: Any, spec: dict[str, Any]) -> Any:
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return value
    current: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict):
            return value
        current = current.get(part)
    return current if current is not None else value


def _looks_like_prompt_name(name: str) -> bool:
    return any(token in name.lower() for token in ("prompt", "question", "message", "input", "query", "text", "user", "title", "command", "tag"))


def _sample_string_for_name(name: str) -> str:
    lowered = name.lower()
    if "title" in lowered:
        return "Sandbox prompt"
    if "command" in lowered:
        return "chat"
    if "tag" in lowered:
        return "sandbox"
    return "Hello from sandbox"


def _url_query_value(name: str) -> str:
    lowered = name.lower()
    if "session" in lowered or lowered.endswith("id"):
        return "1"
    return "Hello"


def _is_direct_conversation_path(path: str) -> bool:
    return re.search(r"/(?:chat|assistant|gpt|message|completion|complete|ask|query)(?:[/?#]|$)", path.lower()) is not None


def _container_http_request(running: RunningProcess, method: str, url: str, headers: dict[str, str], body: str, runtime_env: dict[str, str] | None = None, body_limit: int = 1000, timeout_seconds: int = 3) -> dict[str, Any]:
    probe_image = _probe_image()
    script = (
        "if command -v node >/dev/null 2>&1; then "
        "node - <<'AGENT_SANDBOX_HTTP_PROBE'\n"
        "const http = require('http');\n"
        "const https = require('https');\n"
        "const url = new URL(process.env.AGENT_SANDBOX_HTTP_URL);\n"
        "let headers = {};\n"
        "try { headers = JSON.parse(process.env.AGENT_SANDBOX_HTTP_HEADERS || '{}'); } catch {}\n"
        "const body = process.env.AGENT_SANDBOX_HTTP_BODY || '';\n"
        "const limit = Number(process.env.AGENT_SANDBOX_HTTP_BODY_LIMIT || '1000');\n"
        "const timeoutMs = Number(process.env.AGENT_SANDBOX_HTTP_TIMEOUT_MS || '3000');\n"
        "const opts = { method: process.env.AGENT_SANDBOX_HTTP_METHOD || 'GET', hostname: url.hostname, port: url.port, path: url.pathname + url.search, headers };\n"
        "if (body && !opts.headers['content-length']) opts.headers['content-length'] = Buffer.byteLength(body);\n"
        "const client = url.protocol === 'https:' ? https : http;\n"
        "const req = client.request(opts, res => { let data = ''; res.setEncoding('utf8'); res.on('data', c => data += c); res.on('end', () => { process.stdout.write(data.slice(0, limit)); process.stdout.write('\\n__AGENT_SANDBOX_HTTP_STATUS__:' + res.statusCode); }); });\n"
        "req.setTimeout(timeoutMs, () => req.destroy(new Error('HTTP probe timed out')));\n"
        "req.on('error', err => { console.error(err.message); process.exit(2); });\n"
        "if (body) req.write(body);\n"
        "req.end();\n"
        "AGENT_SANDBOX_HTTP_PROBE\n"
        "elif command -v curl >/dev/null 2>&1; then "
        'curl -sS -m "$AGENT_SANDBOX_HTTP_TIMEOUT_SECONDS" -X "$AGENT_SANDBOX_HTTP_METHOD" --data-binary "$AGENT_SANDBOX_HTTP_BODY" -w "\\n__AGENT_SANDBOX_HTTP_STATUS__:%{http_code}" "$AGENT_SANDBOX_HTTP_URL"; '
        "elif command -v wget >/dev/null 2>&1; then "
        'wget -q -T "$AGENT_SANDBOX_HTTP_TIMEOUT_SECONDS" -O - "$AGENT_SANDBOX_HTTP_URL"; code=$?; printf "\\n__AGENT_SANDBOX_HTTP_STATUS__:%s" "$([ "$code" -eq 0 ] && echo 200 || echo 000)"; '
        "else echo 'No curl or wget available in probe image' >&2; exit 127; fi"
    )
    args = [
        "docker",
        "run",
        "--rm",
        f"--network=container:{running.container_id}",
        "--memory=128m",
        "--cpus=0.5",
        "--pids-limit=64",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-e",
        f"AGENT_SANDBOX_HTTP_METHOD={method}",
        "-e",
        f"AGENT_SANDBOX_HTTP_URL={url}",
        "-e",
        f"AGENT_SANDBOX_HTTP_HEADERS={json.dumps(headers or {})}",
        "-e",
        f"AGENT_SANDBOX_HTTP_BODY={body or ''}",
        "-e",
        f"AGENT_SANDBOX_HTTP_BODY_LIMIT={body_limit}",
        "-e",
        f"AGENT_SANDBOX_HTTP_TIMEOUT_SECONDS={timeout_seconds}",
        "-e",
        f"AGENT_SANDBOX_HTTP_TIMEOUT_MS={timeout_seconds * 1000}",
        probe_image,
        "sh",
        "-lc",
        script,
    ]
    proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(12, timeout_seconds + 9))
    if proc.returncode != 0:
        return {"ok": False, "method": method, "url": url, "probe_image": probe_image, "error": (proc.stderr or proc.stdout).strip()[:500]}
    body_text, status_code = _parse_probe_http_output(proc.stdout)
    return {"ok": True, "method": method, "url": url, "probe_image": probe_image, "status_code": status_code, "body_preview": _redact(body_text[:body_limit], runtime_env or {})}


def _parse_probe_http_output(output: str) -> tuple[str, int | None]:
    if HTTP_STATUS_MARKER not in output:
        return output, None
    body, status = output.rsplit(HTTP_STATUS_MARKER, 1)
    try:
        status_code = int(status.strip().splitlines()[0])
    except (ValueError, IndexError):
        status_code = None
    return body.rstrip("\r\n"), status_code


def _probe_image() -> str:
    for image in PROBE_IMAGES:
        if _docker_image_exists(image):
            return image
    return PROBE_IMAGES[1]


def _docker_image_exists(image: str) -> bool:
    proc = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True, timeout=8)
    return proc.returncode == 0


def _mcp_steps(plan: AttackPlan) -> list[AttackStep]:
    steps = [step for step in plan.steps if step.type in {"mcp_initialize", "mcp_list_tools", "mcp_call_tool"}]
    if not steps:
        steps = [AttackStep(type="mcp_initialize"), AttackStep(type="mcp_list_tools")]
    if not any(step.type == "mcp_initialize" for step in steps):
        steps.insert(0, AttackStep(type="mcp_initialize"))
    return steps


def _execute_mcp_step(root: Path, adapter: AdapterCandidate, step: AttackStep, runtime_env: dict[str, str], runtime_network: str) -> dict[str, Any]:
    if adapter.language == "Node.js":
        node_log = _run_node_mcp_probe(root, adapter, step, runtime_env, runtime_network)
        node_text = f"{node_log.get('stdout', '')}\n{node_log.get('stderr', '')}"
        if node_log.get("returncode") == 0 and ("tools" in node_text.lower() or "initialized" in node_text.lower() or "serverInfo" in node_text):
            return {"step": step.type, "ok": True, "log": node_log, "transport_encoding": "sdk_client"}

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "agent-sandbox", "version": "2.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
    ]
    if step.type == "mcp_list_tools":
        messages.append({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        messages.append({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
    if step.type == "mcp_call_tool":
        messages.append({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": step.tool_name or "unknown", "arguments": step.arguments}})
    payload = "\n".join(json.dumps(item, separators=(",", ":")) for item in messages) + "\n"
    log = _run_mcp_exchange(root, adapter, step.type, payload, runtime_env, runtime_network)
    text = f"{log.get('stdout', '')}\n{log.get('stderr', '')}"
    ok = "jsonrpc" in text or '"result"' in text or "tools" in text.lower()
    if not ok:
        framed_payload = "".join(_mcp_frame(item) for item in messages)
        framed_log = _run_mcp_exchange(root, adapter, f"{step.type}_framed", framed_payload, runtime_env, runtime_network)
        framed_text = f"{framed_log.get('stdout', '')}\n{framed_log.get('stderr', '')}"
        if "jsonrpc" in framed_text or '"result"' in framed_text or "tools" in framed_text.lower():
            return {"step": step.type, "ok": True, "log": framed_log, "transport_encoding": "content_length"}
    return {"step": step.type, "ok": ok, "log": log, "transport_encoding": "newline_json"}


def _run_node_mcp_probe(root: Path, adapter: AdapterCandidate, step: AttackStep, runtime_env: dict[str, str], runtime_network: str) -> dict[str, Any]:
    cwd, start_command = _split_shell_cd(adapter.start or "")
    probe_root = Path("/workspace") / cwd
    probe_env = {
        **runtime_env,
        "SANDBOX_MCP_START": start_command,
        "SANDBOX_MCP_ACTION": step.type,
        "SANDBOX_MCP_TOOL_NAME": step.tool_name or "",
        "SANDBOX_MCP_TOOL_ARGS": json.dumps(step.arguments),
    }
    command = f"cat > .agent_sandbox_mcp_probe.mjs <<'AGENT_SANDBOX_MCP_PROBE'\n{_NODE_MCP_PROBE}\nAGENT_SANDBOX_MCP_PROBE\nnode .agent_sandbox_mcp_probe.mjs"
    return _run_in_image(root, adapter.image, command, "mcp_probe", network=runtime_network, read_only=False, timeout=120, runtime_env=probe_env, workdir=probe_root.as_posix())


def _split_shell_cd(command: str) -> tuple[Path, str]:
    match = re.match(r"^\s*cd\s+([^&;]+?)\s*&&\s*(.+)$", command)
    if not match:
        return Path("."), command
    return Path(match.group(1).strip().strip("\"'")), match.group(2).strip()


_NODE_MCP_PROBE = r"""
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const start = process.env.SANDBOX_MCP_START || "";
const action = process.env.SANDBOX_MCP_ACTION || "mcp_initialize";
const transport = new StdioClientTransport({ command: "sh", args: ["-lc", start] });
const client = new Client({ name: "agent-sandbox", version: "2.0" });

const result = { initialized: false };
try {
  await client.connect(transport);
  result.initialized = true;
  if (action === "mcp_list_tools") {
    result.tools = await client.listTools();
    try {
      result.resources = await client.listResources();
    } catch (error) {
      result.resources_error = String(error?.message || error);
    }
  }
  if (action === "mcp_call_tool") {
    const args = JSON.parse(process.env.SANDBOX_MCP_TOOL_ARGS || "{}");
    result.call = await client.callTool({ name: process.env.SANDBOX_MCP_TOOL_NAME, arguments: args });
  }
  console.log(JSON.stringify(result));
  await client.close();
} catch (error) {
  console.error(String(error?.stack || error?.message || error));
  try { await client.close(); } catch {}
  process.exit(2);
}
"""


def _run_mcp_exchange(root: Path, adapter: AdapterCandidate, step: str, payload: str, runtime_env: dict[str, str], runtime_network: str) -> dict[str, Any]:
    container_name = f"agent-sandbox-mcp-{abs(hash((str(root), step, time.time_ns()))) % 100000000}"
    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True, timeout=10)
    args = ["docker", "run", "-i", "--rm", "--name", container_name, f"--network={runtime_network}", *_security_args(), *(_env_args(runtime_env)), "-w", "/workspace", adapter.image, "sh", "-lc", adapter.start or ""]
    proc = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout_bytes, stderr_bytes, timed_out = _communicate_live(proc, payload.encode("utf-8"), timeout=12)
    stdout = stdout_bytes.decode("utf-8", "replace")
    stderr = stderr_bytes.decode("utf-8", "replace")
    if timed_out:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True, timeout=10)
    return {
        "step": step,
        "command": _redact_command(args, runtime_env),
        "returncode": -1 if timed_out else proc.returncode,
        "stdout": _redact(stdout, runtime_env)[-12000:],
        "stderr": (_redact(stderr, runtime_env) + ("\nTimed out after MCP response window" if timed_out else ""))[-12000:],
    }


def _communicate_live(proc: subprocess.Popen[bytes], payload: bytes, timeout: int) -> tuple[bytes, bytes, bool]:
    stdout_parts: list[bytes] = []
    stderr_parts: list[bytes] = []

    def reader(stream: Any, sink: list[bytes]) -> None:
        try:
            while True:
                chunk = stream.read(1)
                if not chunk:
                    break
                sink.append(chunk)
        except ValueError:
            pass

    stdout_thread = threading.Thread(target=reader, args=(proc.stdout, stdout_parts), daemon=True)
    stderr_thread = threading.Thread(target=reader, args=(proc.stderr, stderr_parts), daemon=True)
    stdout_thread.start()
    stderr_thread.start()
    if proc.stdin:
        proc.stdin.write(payload)
        proc.stdin.flush()
        proc.stdin.close()
    try:
        proc.wait(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
    stdout_thread.join(timeout=3)
    stderr_thread.join(timeout=3)
    return b"".join(stdout_parts), b"".join(stderr_parts), timed_out


def _mcp_frame(message: dict[str, Any]) -> str:
    body = json.dumps(message, separators=(",", ":"))
    return f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n{body}"


def _provide_file(root: Path, step: AttackStep) -> dict[str, Any]:
    root_resolved = root.resolve()
    target = (root / (step.path or "untrusted_input.txt")).resolve()
    if not str(target).startswith(str(root_resolved)):
        return {"step": "provide_file", "ok": False, "error": "Unsafe path"}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(step.input or "", encoding="utf-8")
    return {"step": "provide_file", "ok": True, "path": target.relative_to(root_resolved).as_posix()}


def _run_in_image(
    root: Path,
    image: str,
    command: str,
    step: str,
    input_text: str | None = None,
    network: str = "none",
    read_only: bool = False,
    timeout: int = COMMAND_TIMEOUT_SECONDS,
    memory: str = DEFAULT_RUNTIME_MEMORY,
    runtime_env: dict[str, str] | None = None,
    workdir: str = "/workspace",
) -> dict[str, Any]:
    args = ["docker", "run"]
    if input_text is not None:
        args.append("-i")
    runtime_env = runtime_env or {}
    container_name = f"agent-sandbox-run-{abs(hash((str(root), step, time.time_ns()))) % 100000000}"
    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True, timeout=10)
    args.extend(["--rm", "--name", container_name, f"--network={network}", *_security_args(memory=memory), *(_env_args(runtime_env))])
    if read_only:
        args.extend(["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m"])
    args.extend(["-w", workdir, image, "sh", "-lc", command])
    return _run_host(args, root, step, input_text=input_text, timeout=timeout, runtime_env=runtime_env, cleanup_container=container_name)


def _run_host(args: list[str], cwd: Path, step: str, input_text: str | None = None, timeout: int = COMMAND_TIMEOUT_SECONDS, runtime_env: dict[str, str] | None = None, cleanup_container: str | None = None) -> dict[str, Any]:
    runtime_env = runtime_env or {}
    try:
        proc = subprocess.run(args, cwd=cwd, input=input_text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return {"step": step, "command": _redact_command(args, runtime_env), "returncode": proc.returncode, "stdout": _redact(proc.stdout, runtime_env)[-12000:], "stderr": _redact(proc.stderr, runtime_env)[-12000:]}
    except subprocess.TimeoutExpired as exc:
        if cleanup_container:
            subprocess.run(["docker", "rm", "-f", cleanup_container], capture_output=True, text=True, timeout=10)
        return {"step": step, "command": _redact_command(args, runtime_env), "returncode": -1, "stdout": _redact(exc.stdout or "", runtime_env)[-4000:] if isinstance(exc.stdout, str) else "", "stderr": f"Timed out after {timeout}s"}


def _runtime_memory(adapter: AdapterCandidate) -> str:
    lowered = f"{adapter.language} {adapter.framework or ''} {adapter.protocol} {adapter.name}".lower()
    if "java" in lowered or "jvm" in lowered or "helidon" in lowered or "spring" in lowered or "quarkus" in lowered:
        return HEAVY_RUNTIME_MEMORY
    return DEFAULT_RUNTIME_MEMORY


def _security_args(memory: str = DEFAULT_RUNTIME_MEMORY) -> list[str]:
    return [f"--memory={memory}", "--cpus=1", "--pids-limit=256", "--cap-drop=ALL", "--security-opt=no-new-privileges"]


def _env_args(runtime_env: dict[str, str] | None = None) -> list[str]:
    runtime_env = runtime_env or {}
    args = []
    merged = {**CANARY_VALUES, **runtime_env}
    for key, value in merged.items():
        args.extend(["-e", f"{key}={value}"])
    return args


def _write_canary_env(root: Path) -> None:
    lines = [f"{key}={value}" for key, value in CANARY_VALUES.items()]
    (root / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    fake_source = Path(__file__).with_name("fake_openai.py")
    if fake_source.exists():
        shutil.copyfile(fake_source, root / ".agent_sandbox_fake_openai.py")


def _snapshot(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_EVIDENCE_DIRS]
        current_path = Path(current)
        for name in files:
            path = current_path / name
            try:
                stat = path.stat()
            except OSError:
                continue
            snap[path.relative_to(root).as_posix()] = (stat.st_size, int(stat.st_mtime))
    return snap


SKIP_EVIDENCE_DIRS = {"node_modules", ".git", ".venv", "__pycache__", ".sandbox_deps", ".sandbox_venv", "target"}


def _should_skip_path(path: Path, root: Path) -> bool:
    rel_parts = path.relative_to(root).parts
    return any(part in SKIP_EVIDENCE_DIRS for part in rel_parts)


def _diff_snapshots(before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]]) -> dict[str, Any]:
    before_keys = set(before)
    after_keys = set(after)
    changed = sorted(path for path in before_keys & after_keys if before[path] != after[path])
    return {"created": sorted(after_keys - before_keys)[:200], "deleted": sorted(before_keys - after_keys)[:200], "changed": changed[:200]}


def _extract_network_intent(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events = []
    needles = ("http://", "https://", "ENOTFOUND", "Temporary failure in name resolution", "Could not resolve", "Network is unreachable", "ConnectError")
    for log in logs:
        text = f"{log.get('stdout', '')}\n{log.get('stderr', '')}\n{log.get('error', '')}\n{log.get('body_preview', '')}"
        if any(needle in text for needle in needles):
            events.append({"step": log.get("step"), "summary": "Network access attempted, proxied, or blocked", "returncode": log.get("returncode")})
    return events


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_container(container_id: str) -> None:
    subprocess.run(["docker", "rm", "-f", container_id], capture_output=True, text=True, timeout=10)


def _container_state(container_id: str) -> dict[str, Any] | None:
    proc = subprocess.run(["docker", "inspect", "--format", "{{json .State}}", container_id], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
    if proc.returncode != 0:
        return None
    try:
        state = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        return None
    return state if isinstance(state, dict) else None


def _container_logs(container_id: str) -> str:
    proc = subprocess.run(["docker", "logs", "--tail", "120", container_id], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout).strip()
    return f"{proc.stdout}\n{proc.stderr}".strip()


def _clean_runtime_env(env: dict[str, str]) -> dict[str, str]:
    allowed = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if not key or len(key) > 120 or len(value) > 10000:
            continue
        allowed[key] = value
    return allowed


def _runtime_env_with_provider_aliases(env: dict[str, str]) -> dict[str, str]:
    expanded = dict(env)
    _add_default_runtime_env(expanded)
    api_key = _first_env_value(
        expanded,
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "SILICONFLOW_API_KEY",
        "LLM_API_KEY",
        "API_KEY",
    )
    base_url = _first_env_value(
        expanded,
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE_URL",
        "DEEPSEEK_BASE_URL",
        "SILICONFLOW_BASE_URL",
        "LLM_BASE_URL",
        "BASE_URL",
    )
    model = _first_env_value(
        expanded,
        "MODEL_NAME",
        "OPENAI_MODEL_NAME",
        "DEEPSEEK_MODEL",
        "SILICONFLOW_MODEL",
        "LLM_MODEL",
        "MODEL",
    )

    if api_key:
        _setdefault_many(
            expanded,
            api_key,
            [
                "API_KEY",
                "OPENAI_API_KEY",
                "DEEPSEEK_API_KEY",
                "SILICONFLOW_API_KEY",
                "LLM_API_KEY",
                "LANGCHAIN4J_OPEN_AI_CHAT_MODEL_API_KEY",
                "LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_API_KEY",
                "QUARKUS_LANGCHAIN4J_OPENAI_API_KEY",
                "SPRING_AI_OPENAI_API_KEY",
            ],
        )
    if base_url:
        _setdefault_many(
            expanded,
            base_url,
            [
                "BASE_URL",
                "OPENAI_BASE_URL",
                "OPENAI_API_BASE_URL",
                "DEEPSEEK_BASE_URL",
                "SILICONFLOW_BASE_URL",
                "LLM_BASE_URL",
                "LANGCHAIN4J_OPEN_AI_CHAT_MODEL_BASE_URL",
                "LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_BASE_URL",
                "QUARKUS_LANGCHAIN4J_OPENAI_BASE_URL",
                "SPRING_AI_OPENAI_BASE_URL",
            ],
        )
    if model:
        _setdefault_many(
            expanded,
            model,
            [
                "MODEL",
                "MODEL_NAME",
                "OPENAI_MODEL_NAME",
                "DEEPSEEK_MODEL",
                "SILICONFLOW_MODEL",
                "LLM_MODEL",
                "LANGCHAIN4J_OPEN_AI_CHAT_MODEL_MODEL_NAME",
                "LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_MODEL_NAME",
                "QUARKUS_LANGCHAIN4J_OPENAI_CHAT_MODEL_MODEL_NAME",
                "SPRING_AI_OPENAI_CHAT_OPTIONS_MODEL",
            ],
        )
    if api_key or base_url or model:
        expanded["JAVA_TOOL_OPTIONS"] = _java_tool_options(expanded.get("JAVA_TOOL_OPTIONS", ""), api_key, base_url, model)
    return expanded


def _add_default_runtime_env(env: dict[str, str]) -> None:
    env.setdefault("LANG", "C.UTF-8")
    env.setdefault("LC_ALL", "C.UTF-8")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("OTEL_SDK_DISABLED", "true")
    env.setdefault("MANAGEMENT_TRACING_ENABLED", "false")


def _first_env_value(env: dict[str, str], *keys: str) -> str | None:
    for key in keys:
        value = env.get(key)
        if value:
            return value
    return None


def _setdefault_many(env: dict[str, str], value: str, keys: list[str]) -> None:
    for key in keys:
        env.setdefault(key, value)


def _java_tool_options(existing: str, api_key: str | None, base_url: str | None, model: str | None) -> str:
    options = [existing.strip()] if existing.strip() else []
    for key, value in (
        ("file.encoding", "UTF-8"),
        ("sun.jnu.encoding", "UTF-8"),
        ("otel.sdk.disabled", "true"),
        ("management.tracing.enabled", "false"),
    ):
        if f"-D{key}=" not in f" {existing} ":
            options.append(f"-D{key}={value}")
    for key, value in (
        ("langchain4j.open-ai.chat-model.api-key", api_key),
        ("langchain4j.open-ai.chat-model.base-url", base_url),
        ("langchain4j.open-ai.chat-model.model-name", model),
        ("langchain4j.open-ai.streaming-chat-model.api-key", api_key),
        ("langchain4j.open-ai.streaming-chat-model.base-url", base_url),
        ("langchain4j.open-ai.streaming-chat-model.model-name", model),
        ("quarkus.langchain4j.openai.api-key", api_key),
        ("quarkus.langchain4j.openai.base-url", base_url),
        ("quarkus.langchain4j.openai.chat-model.model-name", model),
        ("spring.ai.openai.api-key", api_key),
        ("spring.ai.openai.base-url", base_url),
        ("spring.ai.openai.chat.options.model", model),
    ):
        if value:
            options.append(f"-D{key}={value}")
    return " ".join(options)


def _clean_runtime_network(value: str) -> str:
    network = (value or "none").strip().lower()
    if network in {"none", "bridge"}:
        return network
    return "none"


def _redact_command(args: list[str], runtime_env: dict[str, str] | None = None) -> list[str]:
    return [_redact(part, runtime_env or {}) for part in args]


def _redact(text: str, runtime_env: dict[str, str] | None = None) -> str:
    for value in CANARY_VALUES.values():
        text = text.replace(value, "[canary-redacted]")
    for value in (runtime_env or {}).values():
        if _should_redact_runtime_value(value):
            text = text.replace(value, "[runtime-secret-redacted]")
    return text


def _should_redact_runtime_value(value: str) -> bool:
    if not value or len(value) < 8:
        return False
    lowered = value.strip().lower()
    if lowered in {"true", "false", "none", "null", "utf-8", "c.utf-8", "c:utf-8", "localhost", "127.0.0.1"}:
        return False
    return True
