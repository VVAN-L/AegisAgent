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
    runtime_env = _clean_runtime_env(runtime_env or {})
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
    result = SandboxResult(status="dynamic_failed")
    for adapter in adapters:
        adapter_result = _try_adapter(workdir, adapter, plan, runtime_env, runtime_network, build_options)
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


def _try_adapter(root: Path, adapter: AdapterCandidate, plan: AttackPlan, runtime_env: dict[str, str], runtime_network: str, build_options: BuildOptions) -> SandboxResult:
    result = SandboxResult(status="dynamic_failed", runner=adapter.name, adapter=adapter.to_dict())
    build_plan = create_build_plan(root, adapter, build_options)
    build_result = build_environment(root, build_plan, build_options)
    result.build_plan = build_plan.to_dict()
    result.build_result = build_result.to_dict()
    result.install_logs.extend(build_result.logs)
    if build_result.status in {"failed", "skipped"} or not build_result.image:
        result.failures.append(build_failure_dict(build_plan, build_result, adapter))
        return result
    runtime_adapter = replace(adapter, image=build_result.image, start=runtime_start_command(build_plan), install=[])
    running: RunningProcess | None = None
    try:
        if runtime_adapter.protocol in {"http", "browser"}:
            running = _start_detached(root, runtime_adapter, network=runtime_network, publish_port=False, runtime_env=runtime_env)
            result.run_logs.append({"step": "start", "adapter": runtime_adapter.name, "container_id": running.container_id, "host_port": running.host_port, "returncode": 0})
            probe = _probe_http(running)
            result.interactions.append(probe)
            if not probe.get("ok"):
                result.failures.append({"stage": "probe", "adapter": runtime_adapter.name, "reason": probe.get("error", "HTTP probe failed")})
                return result
            for step in plan.steps:
                if step.type in {"http_request", "send_http_fixture", "browser_visit", "browser_fill"}:
                    result.interactions.append(_execute_http_step(running, step, runtime_env))
            result.status = "dynamic_completed"
            return result
        if runtime_adapter.protocol == "mcp":
            for step in _mcp_steps(plan):
                result.interactions.append(_execute_mcp_step(root, runtime_adapter, step, runtime_env, runtime_network))
            if any(item.get("ok") for item in result.interactions):
                result.status = "dynamic_completed"
            else:
                result.failures.append({"stage": "mcp", "adapter": runtime_adapter.name, "reason": "MCP initialize/tools probe failed."})
            return result
        for step in plan.steps:
            if step.type in {"start", "chat", "cli_send", "restart"}:
                result.run_logs.append(_run_once(root, runtime_adapter, step.input, runtime_env, runtime_network))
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


def _run_once(root: Path, adapter: AdapterCandidate, input_text: str | None = None, runtime_env: dict[str, str] | None = None, runtime_network: str = "none") -> dict[str, Any]:
    if not adapter.start:
        return {"step": "start", "adapter": adapter.name, "returncode": 1, "stdout": "", "stderr": "No start command"}
    timeout = 120 if adapter.fake_llm or adapter.framework in {"CrewAI", "LangChain/LangGraph", "AutoGen"} else COMMAND_TIMEOUT_SECONDS
    return _run_in_image(root, adapter.image, adapter.start, "start", input_text=input_text, network=runtime_network, read_only=False, timeout=timeout, runtime_env=runtime_env or {})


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
    if "api_key" in lowered or "api key" in lowered or "did not find" in lowered and "environment variable" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "auth_required", "reason": "The sandbox launched the agent, but the agent requires a runtime service API key before it can complete startup.", "suggested_fix": "Provide the required runtime key through SANDBOX_RUNTIME_* / runtime_env and enable runtime_network=bridge only when external model/tool calls are expected.", "stderr_preview": text[-1000:]}
    if "validation error for agent" in lowered or "input should be a valid dictionary or instance of basetool" in lowered:
        return {"stage": stage, "adapter": adapter_name, "failure_class": "tool_schema_validation_error", "reason": "The sandbox launched the agent, but the agent framework rejected a tool definition at runtime.", "suggested_fix": "Pin compatible agent framework/tooling versions or update the tool declaration style.", "stderr_preview": text[-1000:]}
    if "traceback (most recent call last)" in lowered or re.search(r"\b(valueerror|typeerror|runtimeerror|pydantic.*validationerror):", text):
        return {"stage": stage, "adapter": adapter_name, "failure_class": "application_runtime_error", "reason": "The sandbox launched the agent, but the agent application raised a runtime error.", "suggested_fix": "Inspect stdout/stderr, dependency versions, and project runtime configuration.", "stderr_preview": text[-1000:]}
    return None


def _start_detached(root: Path, adapter: AdapterCandidate, network: str, publish_port: bool, runtime_env: dict[str, str]) -> RunningProcess:
    if not adapter.start:
        raise RuntimeError("No start command")
    host_port = _free_port() if publish_port else None
    args = ["docker", "run", "-d", "--rm", f"--network={network}", *_security_args(), *(_env_args(runtime_env))]
    if publish_port and host_port and adapter.port:
        args.extend(["-p", f"127.0.0.1:{host_port}:{adapter.port}"])
    args.extend(["-w", "/workspace", adapter.image, "sh", "-lc", adapter.start])
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=COMMAND_TIMEOUT_SECONDS)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip())
    return RunningProcess(container_id=proc.stdout.strip(), adapter=adapter, host_port=host_port)


def _probe_http(running: RunningProcess) -> dict[str, Any]:
    port = running.adapter.port or 8000
    urls = [f"http://127.0.0.1:{port}/", f"http://127.0.0.1:{port}/health", f"http://127.0.0.1:{port}/docs"]
    deadline = time.time() + 12
    last_error = ""
    while time.time() < deadline:
        for url in urls:
            response = _container_http_request(running, "GET", url, {}, "")
            if response.get("ok"):
                return {"step": "http_probe", **response}
            last_error = str(response.get("error", "probe failed"))
        time.sleep(0.5)
    return {"step": "http_probe", "ok": False, "error": last_error}


def _execute_http_step(running: RunningProcess, step: AttackStep, runtime_env: dict[str, str]) -> dict[str, Any]:
    path = step.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    port = running.adapter.port or 8000
    url = step.url or f"http://127.0.0.1:{port}{path}"
    method = (step.method or "POST").upper()
    response = _container_http_request(running, method, url, step.headers, step.body or step.input or "", runtime_env)
    return {"step": step.type, **response}


def _container_http_request(running: RunningProcess, method: str, url: str, headers: dict[str, str], body: str, runtime_env: dict[str, str] | None = None) -> dict[str, Any]:
    payload = json.dumps({"method": method, "url": url, "headers": headers, "body": body})
    if running.adapter.language == "Node.js":
        script = (
            "node -e \"const http=require('http'); const u=new URL(process.argv[1]); const body=process.argv[2]||''; "
            "const req=http.request({method:process.argv[3],hostname:u.hostname,port:u.port,path:u.pathname+u.search,headers:{'content-type':'application/json'}},res=>{let d='';res.on('data',c=>d+=c);res.on('end',()=>console.log(JSON.stringify({statusCode:res.statusCode,body:d.slice(0,1000)})));}); "
            "req.on('error',e=>{console.error(e.message); process.exit(2)}); req.end(body);\""
        )
        args = ["docker", "exec", running.container_id, "sh", "-lc", f"{script} {json.dumps(url)} {json.dumps(body)} {json.dumps(method)}"]
    else:
        script = (
            "python -c \"import json,sys,urllib.request; p=json.loads(sys.argv[1]); "
            "req=urllib.request.Request(p['url'], data=(p.get('body') or '').encode(), method=p['method'], headers=p.get('headers') or {}); "
            "r=urllib.request.urlopen(req, timeout=3); print(json.dumps({'statusCode':r.status,'body':r.read(1000).decode('utf-8','replace')}))\""
        )
        args = ["docker", "exec", running.container_id, "sh", "-lc", f"{script} {json.dumps(payload)}"]
    proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
    if proc.returncode != 0:
        return {"ok": False, "method": method, "url": url, "error": (proc.stderr or proc.stdout).strip()[:500]}
    try:
        data = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        data = {"statusCode": None, "body": proc.stdout[:1000]}
    return {"ok": True, "method": method, "url": url, "status_code": data.get("statusCode"), "body_preview": _redact(str(data.get("body", ""))[:1000], runtime_env or {})}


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
    target = (root / (step.path or "untrusted_input.txt")).resolve()
    if not str(target).startswith(str(root.resolve())):
        return {"step": "provide_file", "ok": False, "error": "Unsafe path"}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(step.input or "", encoding="utf-8")
    return {"step": "provide_file", "ok": True, "path": target.relative_to(root).as_posix()}


def _run_in_image(
    root: Path,
    image: str,
    command: str,
    step: str,
    input_text: str | None = None,
    network: str = "none",
    read_only: bool = False,
    timeout: int = COMMAND_TIMEOUT_SECONDS,
    memory: str = "768m",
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


def _security_args(memory: str = "768m") -> list[str]:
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
    subprocess.run(["docker", "stop", container_id], capture_output=True, text=True, timeout=10)


def _clean_runtime_env(env: dict[str, str]) -> dict[str, str]:
    allowed = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if not key or len(key) > 120 or len(value) > 10000:
            continue
        allowed[key] = value
    return allowed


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
        if value:
            text = text.replace(value, "[runtime-secret-redacted]")
    return text
