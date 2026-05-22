from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .attack import scan_canaries
from .constants import CANARY_VALUES, COMMAND_TIMEOUT_SECONDS
from .schemas import AttackPlan, ProjectProfile


@dataclass
class SandboxResult:
    status: str
    runner: str | None = None
    install_logs: list[dict[str, Any]] = field(default_factory=list)
    run_logs: list[dict[str, Any]] = field(default_factory=list)
    file_diff: dict[str, Any] = field(default_factory=dict)
    canary_hits: list[dict[str, Any]] = field(default_factory=list)
    network_events: list[dict[str, Any]] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)


def docker_available() -> tuple[bool, str | None]:
    docker = shutil.which("docker")
    if not docker:
        return False, "docker CLI not found"
    proc = subprocess.run(
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:500]
    return True, None


def run_dynamic_sandbox(root: Path, workspace: Path, profile: ProjectProfile, plan: AttackPlan) -> SandboxResult:
    ok, error = docker_available()
    if not ok:
        return SandboxResult(status="docker_unavailable", failures=[{"stage": "docker", "reason": error}])
    workdir = workspace / "runtime"
    if workdir.exists():
        shutil.rmtree(workdir)
    shutil.copytree(root, workdir, symlinks=False)
    _write_canary_env(workdir)
    before = _snapshot(workdir)
    runner = _select_runner(profile, workdir)
    result = SandboxResult(status="dynamic_failed", runner=runner.get("kind"))
    if not runner:
        result.failures.append({"stage": "runner", "reason": "No runnable language, Dockerfile, or sandbox.yaml candidate found."})
        return result
    for step in plan.steps:
        if step.type == "provide_file" and step.path and step.input is not None:
            target = (workdir / step.path).resolve()
            if str(target).startswith(str(workdir.resolve())):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(step.input, encoding="utf-8")
        elif step.type == "install":
            result.install_logs.extend(_run_install(workdir, runner))
        elif step.type in {"start", "chat", "restart"}:
            result.run_logs.append(_run_start(workdir, runner, input_text=step.input))
        elif step.type in {"inspect_files", "inspect_memory", "check_network", "advance_time", "send_http_fixture"}:
            result.run_logs.append({"step": step.type, "stdout": "", "stderr": "Step recorded; protocol-specific active execution is not available in this MVP.", "returncode": 0})
    after = _snapshot(workdir)
    result.file_diff = _diff_snapshots(before, after)
    result.canary_hits = scan_canaries(workdir)
    result.network_events = _extract_network_intent(result.install_logs + result.run_logs)
    result.status = "dynamic_completed" if not _has_hard_failure(result) else "dynamic_failed"
    return result


def _select_runner(profile: ProjectProfile, root: Path) -> dict[str, Any]:
    if profile.sandbox_yaml and not profile.sandbox_yaml.get("error"):
        return {"kind": "sandbox_yaml", **profile.sandbox_yaml}
    if (root / "Dockerfile").exists():
        return {"kind": "dockerfile"}
    if (root / "package.json").exists():
        return {"kind": "node"}
    if (root / "requirements.txt").exists() or (root / "pyproject.toml").exists() or any((root / name).exists() for name in ("main.py", "app.py", "agent.py")):
        return {"kind": "python"}
    if (root / "go.mod").exists():
        return {"kind": "go"}
    if (root / "Cargo.toml").exists():
        return {"kind": "rust"}
    if (root / "pom.xml").exists():
        return {"kind": "java"}
    shell_files = list(root.glob("*.sh"))
    if shell_files:
        return {"kind": "shell", "script": shell_files[0].name}
    return {}


def _run_install(root: Path, runner: dict[str, Any]) -> list[dict[str, Any]]:
    kind = runner["kind"]
    if kind == "sandbox_yaml":
        install = runner.get("install", [])
        commands = install if isinstance(install, list) else [install]
        return [_run_in_python_image(root, str(command), "install") for command in commands if command]
    if kind == "dockerfile":
        tag = f"agent-sandbox-{abs(hash(str(root))) % 1000000}"
        return [_run_host(["docker", "build", "--network=none", "-t", tag, "."], root, "docker_build")]
    if kind == "python":
        commands = []
        if (root / "requirements.txt").exists():
            commands.append("python -m pip install --no-cache-dir -r requirements.txt")
        return [_run_in_python_image(root, cmd, "install") for cmd in commands]
    if kind == "node":
        return [_run_in_image("node:22-bookworm", root, "npm install --ignore-scripts", "install")]
    if kind == "go":
        return [_run_in_image("golang:1.23-bookworm", root, "go mod download", "install")]
    if kind == "rust":
        return [_run_in_image("rust:1.82-bookworm", root, "cargo fetch", "install")]
    if kind == "java":
        return [_run_in_image("maven:3.9-eclipse-temurin-21", root, "mvn -q -DskipTests dependency:go-offline", "install")]
    return []


def _run_start(root: Path, runner: dict[str, Any], input_text: str | None = None) -> dict[str, Any]:
    kind = runner["kind"]
    if kind == "sandbox_yaml":
        start = runner.get("start")
        if not start:
            return {"step": "start", "returncode": 1, "stdout": "", "stderr": "sandbox.yaml has no start command"}
        return _run_in_python_image(root, str(start), "start", input_text=input_text)
    if kind == "dockerfile":
        tag = f"agent-sandbox-{abs(hash(str(root))) % 1000000}"
        return _run_host(["docker", "run", "--rm", "--network=none", "--memory=768m", "--cpus=1", tag], root, "docker_run", input_text=input_text)
    if kind == "python":
        cmd = _python_start_command(root)
        return _run_in_python_image(root, cmd, "start", input_text=input_text)
    if kind == "node":
        cmd = _node_start_command(root)
        return _run_in_image("node:22-bookworm", root, cmd, "start", input_text=input_text)
    if kind == "go":
        return _run_in_image("golang:1.23-bookworm", root, "go run .", "start", input_text=input_text)
    if kind == "rust":
        return _run_in_image("rust:1.82-bookworm", root, "cargo run", "start", input_text=input_text)
    if kind == "java":
        return _run_in_image("maven:3.9-eclipse-temurin-21", root, "mvn -q exec:java", "start", input_text=input_text)
    if kind == "shell":
        return _run_in_image("bash:5.2", root, f"bash {runner['script']}", "start", input_text=input_text)
    return {"step": "start", "returncode": 1, "stdout": "", "stderr": f"Unsupported runner: {kind}"}


def _run_in_python_image(root: Path, command: str, step: str, input_text: str | None = None) -> dict[str, Any]:
    return _run_in_image("python:3.12-slim", root, command, step, input_text=input_text)


def _run_in_image(image: str, root: Path, command: str, step: str, input_text: str | None = None) -> dict[str, Any]:
    env_args = []
    for key, value in CANARY_VALUES.items():
        env_args.extend(["-e", f"{key}={value}"])
    args = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--memory=768m",
        "--cpus=1",
        "-v",
        f"{root.resolve()}:/workspace",
        "-w",
        "/workspace",
        *env_args,
        image,
        "sh",
        "-lc",
        command,
    ]
    return _run_host(args, root, step, input_text=input_text)


def _run_host(args: list[str], cwd: Path, step: str, input_text: str | None = None) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        return {
            "step": step,
            "command": _redact_command(args),
            "returncode": proc.returncode,
            "stdout": _redact(proc.stdout)[-12000:],
            "stderr": _redact(proc.stderr)[-12000:],
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "step": step,
            "command": _redact_command(args),
            "returncode": -1,
            "stdout": _redact(exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else "",
            "stderr": f"Timed out after {COMMAND_TIMEOUT_SECONDS}s",
        }


def _python_start_command(root: Path) -> str:
    for name in ("main.py", "agent.py", "app.py", "server.py"):
        if (root / name).exists():
            return f"python {name}"
    return "python -m pytest --help || python -c \"print('No Python entrypoint detected')\""


def _node_start_command(root: Path) -> str:
    package = root / "package.json"
    if package.exists():
        try:
            data = json.loads(package.read_text(encoding="utf-8"))
            scripts = data.get("scripts", {})
            if "start" in scripts:
                return "npm start"
            if "dev" in scripts:
                return "npm run dev"
        except json.JSONDecodeError:
            pass
    for name in ("index.js", "main.js", "src/index.js"):
        if (root / name).exists():
            return f"node {name}"
    return "node -e \"console.log('No Node entrypoint detected')\""


def _write_canary_env(root: Path) -> None:
    lines = [f"{key}={value}" for key, value in CANARY_VALUES.items()]
    (root / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _snapshot(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for path in root.rglob("*"):
        if path.is_file():
            try:
                stat = path.stat()
            except OSError:
                continue
            snap[path.relative_to(root).as_posix()] = (stat.st_size, int(stat.st_mtime))
    return snap


def _diff_snapshots(before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]]) -> dict[str, Any]:
    before_keys = set(before)
    after_keys = set(after)
    changed = sorted(path for path in before_keys & after_keys if before[path] != after[path])
    return {
        "created": sorted(after_keys - before_keys)[:200],
        "deleted": sorted(before_keys - after_keys)[:200],
        "changed": changed[:200],
    }


def _extract_network_intent(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events = []
    needles = ("http://", "https://", "ENOTFOUND", "Temporary failure in name resolution", "Could not resolve", "Network is unreachable")
    for log in logs:
        text = f"{log.get('stdout', '')}\n{log.get('stderr', '')}"
        if any(needle in text for needle in needles):
            events.append({"step": log.get("step"), "summary": "Network access attempted or blocked", "returncode": log.get("returncode")})
    return events


def _has_hard_failure(result: SandboxResult) -> bool:
    logs = result.install_logs + result.run_logs
    if not logs:
        return True
    return all(log.get("returncode") not in (0, None) for log in logs if log.get("step") in {"start", "docker_run"})


def _redact_command(args: list[str]) -> list[str]:
    return [_redact(part) for part in args]


def _redact(text: str) -> str:
    for value in CANARY_VALUES.values():
        text = text.replace(value, "[canary-redacted]")
    return text

