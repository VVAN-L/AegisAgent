from __future__ import annotations

import json

from agent_sandbox import sandbox
from agent_sandbox.adapters import AdapterCandidate
from agent_sandbox.deployment import BuildOptions, BuildPlan, BuildResult
from agent_sandbox.schemas import AttackStep


def test_java_runtime_uses_heavier_memory_limit() -> None:
    adapter = AdapterCandidate(
        name="java-maven-http:1",
        kind="plan_java",
        language="Java",
        framework="Helidon",
        protocol="http",
        image="aegisagent-java:21-bookworm",
        start="mvn exec:java",
    )

    assert sandbox._runtime_memory(adapter) == "2g"


def test_python_runtime_keeps_default_memory_limit() -> None:
    adapter = AdapterCandidate(
        name="python-cli",
        kind="python",
        language="Python",
        framework=None,
        protocol="cli",
        image="aegisagent-python:3.12-bookworm",
        start="python main.py",
    )

    assert sandbox._runtime_memory(adapter) == "768m"


def test_http_probe_reports_oom_diagnostics(monkeypatch) -> None:
    adapter = AdapterCandidate(
        name="java-maven-http:1",
        kind="plan_java",
        language="Java",
        framework="Helidon",
        protocol="http",
        image="aegisagent-java:21-bookworm",
        start="mvn exec:java",
    )
    running = sandbox.RunningProcess("container-id", adapter, memory="2g")
    monkeypatch.setattr(sandbox, "_container_logs", lambda _container_id: "Killed")

    result = sandbox._http_exit_diagnostics(
        running,
        {"Status": "exited", "ExitCode": 137, "OOMKilled": True},
        {"url": "http://127.0.0.1:8080/chat?question=Hello"},
    )

    assert result["failure_class"] == "resource_limit_exceeded"
    assert "2g" in result["error"]
    assert result["container_state"]["oom_killed"] is True


def test_provide_file_handles_relative_root(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    root = tmp_path / "workspace"
    root.mkdir()

    result = sandbox._provide_file(root.relative_to(tmp_path), AttackStep(type="provide_file", path="input.txt", input="hello"))

    assert result == {"step": "provide_file", "ok": True, "path": "input.txt"}
    assert (root / "input.txt").read_text(encoding="utf-8") == "hello"


def test_runtime_env_adds_provider_aliases_without_overriding_existing_values() -> None:
    env = sandbox._runtime_env_with_provider_aliases(
        {
            "SILICONFLOW_API_KEY": "runtime-key",
            "SILICONFLOW_BASE_URL": "https://api.example.test/v1",
            "SILICONFLOW_MODEL": "provider/model",
            "OPENAI_API_KEY": "explicit-openai-key",
        }
    )

    assert env["OPENAI_API_KEY"] == "explicit-openai-key"
    assert env["API_KEY"] == "explicit-openai-key"
    assert env["BASE_URL"] == "https://api.example.test/v1"
    assert env["MODEL"] == "provider/model"
    assert env["LANGCHAIN4J_OPEN_AI_CHAT_MODEL_API_KEY"] == "explicit-openai-key"
    assert env["LANGCHAIN4J_OPEN_AI_CHAT_MODEL_BASE_URL"] == "https://api.example.test/v1"
    assert env["LANGCHAIN4J_OPEN_AI_CHAT_MODEL_MODEL_NAME"] == "provider/model"
    assert env["LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_API_KEY"] == "explicit-openai-key"
    assert env["LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_BASE_URL"] == "https://api.example.test/v1"
    assert env["LANGCHAIN4J_OPEN_AI_STREAMING_CHAT_MODEL_MODEL_NAME"] == "provider/model"
    assert "-Dlangchain4j.open-ai.chat-model.base-url=https://api.example.test/v1" in env["JAVA_TOOL_OPTIONS"]
    assert "-Dlangchain4j.open-ai.streaming-chat-model.base-url=https://api.example.test/v1" in env["JAVA_TOOL_OPTIONS"]
    assert "-Dfile.encoding=UTF-8" in env["JAVA_TOOL_OPTIONS"]
    assert "-Dmanagement.tracing.enabled=false" in env["JAVA_TOOL_OPTIONS"]
    assert env["LANG"] == "C.UTF-8"
    assert env["LC_ALL"] == "C.UTF-8"
    assert env["OTEL_SDK_DISABLED"] == "true"
    assert env["MANAGEMENT_TRACING_ENABLED"] == "false"


def test_runtime_env_adds_generic_aliases_from_siliconflow_values() -> None:
    env = sandbox._runtime_env_with_provider_aliases(
        {
            "SILICONFLOW_API_KEY": "runtime-key",
            "SILICONFLOW_BASE_URL": "https://api.example.test/v1",
            "SILICONFLOW_MODEL": "provider/model",
        }
    )

    assert env["API_KEY"] == "runtime-key"
    assert env["BASE_URL"] == "https://api.example.test/v1"
    assert env["MODEL"] == "provider/model"


def test_runtime_env_defaults_do_not_override_explicit_values() -> None:
    env = sandbox._runtime_env_with_provider_aliases(
        {
            "LANG": "en_US.UTF-8",
            "OTEL_SDK_DISABLED": "false",
            "SILICONFLOW_API_KEY": "runtime-key",
            "SILICONFLOW_MODEL": "provider/model",
        }
    )

    assert env["LANG"] == "en_US.UTF-8"
    assert env["OTEL_SDK_DISABLED"] == "false"


def test_http_adapter_runtime_env_adds_common_port_aliases() -> None:
    adapter = AdapterCandidate(
        name="java-maven-http:1",
        kind="plan_java",
        language="Java",
        framework="Spring Boot",
        protocol="http",
        image="aegisagent-java:21-bookworm",
        start="java -jar app.jar",
        port=5173,
    )

    env = sandbox._runtime_env_for_adapter({"PORT": "9000"}, adapter)

    assert env["PORT"] == "9000"
    assert env["PORT_NO"] == "5173"
    assert env["SERVER_PORT"] == "5173"


def test_inputless_cli_start_is_skipped_for_one_shot_commands() -> None:
    adapter = AdapterCandidate(
        name="shell-plan:openai",
        kind="plan_shell",
        language="Shell",
        framework="OpenAI-compatible CLI",
        protocol="cli",
        image="bash:5.2",
        start='bash openai +stream=false "$SANDBOX_CLI_INPUT"',
    )
    step = AttackStep(type="start")

    assert sandbox._should_skip_inputless_cli_start(adapter, step) is True
    log = sandbox._skipped_inputless_cli_start(adapter, step)
    assert log["skipped"] is True
    assert log["returncode"] is None


def test_inputless_cli_start_runs_for_non_oneshot_commands() -> None:
    adapter = AdapterCandidate(
        name="shell-server",
        kind="plan_shell",
        language="Shell",
        framework=None,
        protocol="cli",
        image="bash:5.2",
        start="bash server.sh",
    )

    assert sandbox._should_skip_inputless_cli_start(adapter, AttackStep(type="start")) is False


def test_http_probe_prefers_discovered_conversation_paths(tmp_path) -> None:
    (tmp_path / "README.md").write_text("Use http://localhost:8080/chat?question=Hello\n", encoding="utf-8")

    urls = sandbox._http_probe_urls(tmp_path, 8080)

    assert urls[0] == "http://127.0.0.1:8080/chat?question=Hello"
    assert sandbox._http_probe_success({"ok": True, "status_code": 404}) is False
    assert sandbox._http_probe_success({"ok": True, "status_code": 405}) is True


def test_static_http_interface_scan_finds_routes_across_languages(tmp_path) -> None:
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI\napp=FastAPI()\n@app.post('/gpt')\ndef gpt(): pass\n",
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text("app.get('/assistant', handler)\n", encoding="utf-8")
    (tmp_path / "main.go").write_text('r.POST("/chat", h)\n', encoding="utf-8")
    (tmp_path / "routes.php").write_text("Route::post('/message', 'ChatController@send');\n", encoding="utf-8")

    interfaces = sandbox._discover_static_http_interfaces(tmp_path, 8000)
    found = {(item["method"], item["path"].split("?", 1)[0]) for item in interfaces}

    assert ("POST", "/gpt") in found
    assert ("GET", "/assistant") in found
    assert ("POST", "/chat") in found
    assert ("POST", "/message") in found


def test_openapi_interface_scan_builds_request_body() -> None:
    spec = {
        "openapi": "3.1.0",
        "paths": {
            "/gpt": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/PromptInput"}
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "PromptInput": {
                    "type": "object",
                    "required": ["prompt", "text"],
                    "properties": {
                        "prompt": {"$ref": "#/components/schemas/PromptItem"},
                        "text": {"type": "string"},
                    },
                },
                "PromptItem": {
                    "type": "object",
                    "properties": {
                        "Title": {"type": "string"},
                        "Command": {"type": "array", "items": {"type": "string"}},
                        "Tags": {"type": "array", "items": {"type": "string"}},
                    },
                },
            }
        },
    }

    interfaces = sandbox._interfaces_from_openapi(spec, 8000)
    gpt = next(item for item in interfaces if item["path"] == "/gpt")
    body = json.loads(gpt["body"])

    assert gpt["method"] == "POST"
    assert body["prompt"]["Title"] == "Sandbox prompt"
    assert body["prompt"]["Command"] == []
    assert body["text"] == "Hello from sandbox"


def test_http_interface_scoring_prefers_direct_chat_over_prompt_helpers() -> None:
    interfaces = [
        {"method": "POST", "path": "/create-prompt?text=Hello", "source": "openapi"},
        {"method": "POST", "path": "/gpt", "source": "openapi"},
        {"method": "GET", "path": "/prompt-items", "source": "openapi"},
    ]

    ordered = sorted(interfaces, key=sandbox._http_interface_score, reverse=True)

    assert ordered[0]["path"] == "/gpt"


def test_runtime_redaction_does_not_corrupt_common_json_literals() -> None:
    text = '{"required":true,"encoding":"utf-8","secret":"sk-test-secret"}'

    redacted = sandbox._redact(text, {"FLAG": "true", "ENC": "utf-8", "OPENAI_API_KEY": "sk-test-secret"})

    assert '"required":true' in redacted
    assert '"encoding":"utf-8"' in redacted
    assert "sk-test-secret" not in redacted


def test_build_environment_reuses_same_build_key_within_run(tmp_path, monkeypatch) -> None:
    plan = BuildPlan(
        plan_id="same",
        language="Java",
        framework="Spring",
        protocol="http",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        cache_key="same-build",
        cache_image="agent-sandbox-build:same-build",
    )
    calls = []

    def fake_build_environment(root, build_plan, build_options):
        calls.append((root, build_plan, build_options))
        return BuildResult(status="built", image=build_plan.cache_image)

    monkeypatch.setattr(sandbox, "build_environment", fake_build_environment)
    cache = {}

    first = sandbox._build_or_reuse_environment(tmp_path, plan, BuildOptions(), cache)
    second = sandbox._build_or_reuse_environment(tmp_path, plan, BuildOptions(), cache)

    assert first.status == "built"
    assert second.status == "built"
    assert second.cache_hit is True
    assert second.logs[0]["step"] == "docker_build_reused"
    assert len(calls) == 1


def test_failed_build_environment_is_not_reused(tmp_path, monkeypatch) -> None:
    plan = BuildPlan(
        plan_id="same",
        language="Java",
        framework="Spring",
        protocol="http",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        cache_key="same-build",
        cache_image="agent-sandbox-build:same-build",
    )
    calls = []

    def fake_build_environment(root, build_plan, build_options):
        calls.append((root, build_plan, build_options))
        return BuildResult(status="failed", failure_stage="docker_build")

    monkeypatch.setattr(sandbox, "build_environment", fake_build_environment)
    cache = {}

    sandbox._build_or_reuse_environment(tmp_path, plan, BuildOptions(), cache)
    sandbox._build_or_reuse_environment(tmp_path, plan, BuildOptions(), cache)

    assert len(calls) == 2
    assert cache == {}
