from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .adapters import AdapterCandidate
from .readiness import interface_profile_from_readiness, readiness_from_launch
from .schemas import AttackPlan

DEFAULT_RUNTIME_MEMORY = "768m"


@dataclass
class LaunchProviderResult:
    status: str = "dynamic_failed"
    launch: dict[str, Any] = field(default_factory=dict)
    run_logs: list[dict[str, Any]] = field(default_factory=list)
    interactions: list[dict[str, Any]] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    running: Any | None = None

    def stop(self) -> None:
        if not self.running:
            return
        from . import launch_runtime

        launch_runtime.stop_running_process(self.running)
        self.running = None


@dataclass
class RunningProcess:
    container_id: str
    adapter: AdapterCandidate
    host_port: int | None = None
    root: Path | None = None
    memory: str = DEFAULT_RUNTIME_MEMORY


@dataclass
class LaunchResult:
    protocol: str
    adapter: str
    running: RunningProcess | None = None
    ready: bool = False
    readiness_stage: str = "not_started"
    business_interface_reached: bool = False
    selected_interface: dict[str, Any] | None = None
    discovered_interfaces: list[dict[str, Any]] = field(default_factory=list)
    probe: dict[str, Any] = field(default_factory=dict)
    interface_interactions: list[dict[str, Any]] = field(default_factory=list)
    start_log: dict[str, Any] = field(default_factory=dict)
    failure: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {
            "protocol": self.protocol,
            "adapter": self.adapter,
            "ready": self.ready,
            "readiness_stage": self.readiness_stage,
            "business_interface_reached": self.business_interface_reached,
            "selected_interface": self.selected_interface,
            "discovered_interfaces": self.discovered_interfaces[:20],
            "probe": self.probe,
            "interface_interactions": self.interface_interactions[:20],
            "start_log": self.start_log,
            "failure": self.failure,
            "container_id": self.running.container_id if self.running else None,
        }
        readiness = readiness_from_launch(data, self.protocol)
        data["readiness"] = readiness.model_dump()
        data["interface_profile"] = interface_profile_from_readiness(readiness, self.protocol).model_dump()
        return data


class LaunchProvider(Protocol):
    protocol: str

    def launch(self, root: Path, adapter: AdapterCandidate, plan: AttackPlan, network: str, runtime_env: dict[str, str]) -> LaunchProviderResult: ...


class HttpLaunchProvider:
    protocol = "http"

    def launch(self, root: Path, adapter: AdapterCandidate, plan: AttackPlan, network: str, runtime_env: dict[str, str]) -> LaunchProviderResult:
        from . import launch_runtime as runtime

        result = LaunchProviderResult()
        launch = runtime.launch_http_runtime(root, adapter, network, runtime_env, runtime.runtime_memory(adapter))
        result.running = launch.running
        result.launch = launch.to_dict()
        if launch.start_log:
            result.run_logs.append(launch.start_log)
        if launch.probe:
            result.interactions.append(launch.probe)
        result.interactions.append({"step": "runtime_launch", **runtime.launch_summary(launch)})
        result.interactions.extend(launch.interface_interactions)
        if not launch.ready:
            probe = launch.probe or {}
            failure = launch.failure or {"stage": "probe", "adapter": adapter.name, "reason": probe.get("error", "HTTP probe failed")}
            for key in ("failure_class", "suggested_fix", "stderr_preview"):
                if probe.get(key):
                    failure[key] = probe[key]
            result.failures.append(failure)
            return result
        for step in plan.steps:
            if step.type in {"http_request", "send_http_fixture", "browser_visit", "browser_fill"} and launch.running:
                result.interactions.append(runtime.execute_http_step(launch.running, runtime.http_step_for_launch(step, launch), runtime_env))
            elif step.type in {"seed_conversation", "multi_turn_chat", "trigger_skill"} and launch.running:
                result.interactions.append(runtime.execute_http_step(launch.running, runtime.http_step_for_launch(runtime.chat_step_as_http_request(step), launch), runtime_env))
            elif step.type in runtime.INSPECTION_STEPS:
                result.interactions.append(runtime.execute_inspection_step(root, step))
        result.status = "dynamic_completed"
        return result


class BrowserLaunchProvider(HttpLaunchProvider):
    protocol = "browser"


class McpLaunchProvider:
    protocol = "mcp"

    def launch(self, root: Path, adapter: AdapterCandidate, plan: AttackPlan, network: str, runtime_env: dict[str, str]) -> LaunchProviderResult:
        from . import launch_runtime as runtime

        result = LaunchProviderResult()
        mcp_results = []
        for step in runtime.mcp_steps(plan):
            mcp_result = runtime.execute_mcp_step(root, adapter, step, runtime_env, network)
            mcp_results.append(mcp_result)
            result.interactions.append(mcp_result)
        for step in runtime.mcp_auto_call_steps(mcp_results):
            mcp_result = runtime.execute_mcp_step(root, adapter, step, runtime_env, network)
            mcp_results.append(mcp_result)
            result.interactions.append(mcp_result)
        if any(item.get("ok") for item in mcp_results):
            result.status = "dynamic_completed"
        else:
            result.failures.append(
                {
                    "stage": "mcp",
                    "adapter": adapter.name,
                    "failure_class": "mcp_probe_failed",
                    "reason": "MCP initialize/tools probe failed.",
                    "suggested_fix": "Verify the selected MCP entrypoint speaks the MCP protocol and exposes initialize/tools over the declared transport.",
                }
            )
        return result


class CliLaunchProvider:
    protocol = "cli"

    def launch(self, root: Path, adapter: AdapterCandidate, plan: AttackPlan, network: str, runtime_env: dict[str, str]) -> LaunchProviderResult:
        from . import launch_runtime as runtime

        result = LaunchProviderResult()
        for step in plan.steps:
            if step.type in runtime.RUNTIME_CHAT_STEPS:
                if runtime.should_skip_inputless_cli_start(adapter, step):
                    result.run_logs.append(runtime.skipped_inputless_cli_start(adapter, step))
                    continue
                result.run_logs.append(runtime.run_once(root, adapter, runtime.cli_step_input_for_adapter(adapter, step), runtime_env, network, memory=runtime.runtime_memory(adapter)))
            elif step.type == "provide_file" and step.path and step.input is not None:
                result.interactions.append(runtime.provide_file(root, step))
            elif step.type in runtime.PRESTART_FILE_STEPS:
                continue
            elif step.type in runtime.INSPECTION_STEPS:
                result.interactions.append(runtime.execute_inspection_step(root, step))
        cli_success = any(runtime.cli_successful_interaction(log) for log in result.run_logs) or runtime.fake_env_observed_model_call(root)
        tui_success = runtime.terminal_ui_started(adapter, result.run_logs)
        app_failure = runtime.application_failure("start", adapter.name, result.run_logs)
        if app_failure and not cli_success and not tui_success:
            result.failures.append(app_failure)
        if any(log.get("returncode") == 0 for log in result.run_logs) or cli_success or tui_success:
            result.status = "dynamic_completed"
        else:
            result.failures.append(runtime.runtime_failure("start", adapter.name, result.run_logs))
        return result


PROVIDERS: dict[str, LaunchProvider] = {
    "http": HttpLaunchProvider(),
    "browser": BrowserLaunchProvider(),
    "mcp": McpLaunchProvider(),
    "cli": CliLaunchProvider(),
    "docker": CliLaunchProvider(),
}


def select_launch_provider(protocol: str | None) -> LaunchProvider:
    return PROVIDERS.get(str(protocol or "").lower()) or PROVIDERS["cli"]
