from __future__ import annotations

from pathlib import Path

from agent_sandbox import deployment
from agent_sandbox.deployment import BuildOptions, BuildPlan, classify_build_failure, create_build_plan
from agent_sandbox.image_reserve import MIRROR_IMAGES, OFFICIAL_IMAGES
from agent_sandbox.static_scan import scan_project


def _selected_plan(root: Path):
    profile, _, _ = scan_project(root)
    adapter = profile.adapter_matches[0]
    from agent_sandbox.adapters import candidate_from_dict

    return create_build_plan(root, candidate_from_dict(adapter), BuildOptions())


def test_python_uv_lock_prefers_uv_sync(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\nversion='0.1.0'\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('ok')", encoding="utf-8")

    plan = _selected_plan(tmp_path)

    assert plan.language == "Python"
    assert any("uv sync --frozen" in command for command in plan.install_commands)
    assert plan.cache_image.startswith("agent-sandbox-build:")


def test_python_requirements_uses_opt_venv(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('ok')", encoding="utf-8")

    plan = _selected_plan(tmp_path)

    assert plan.install_commands[0] == "python -m venv /opt/agent-venv"
    assert any("/opt/agent-venv/bin/python -m pip install -r requirements.txt" in command for command in plan.install_commands)


def test_python_import_extras_are_added_to_build_plan(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\nversion='0.1.0'\ndependencies=[]\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("from langchain_openai import ChatOpenAI\nfrom langchain.tools import tool\n", encoding="utf-8")

    plan = _selected_plan(tmp_path)

    assert any("langchain-openai" in command for command in plan.install_commands)
    assert any("langchain" in command for command in plan.install_commands)


def test_node_lockfile_prefers_npm_ci_and_build(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"scripts":{"build":"tsc","start":"node dist/index.js"}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "index.js").write_text("console.log('ok')", encoding="utf-8")

    plan = _selected_plan(tmp_path)

    assert plan.language == "Node.js"
    assert plan.base_image in {"aegisagent-node:22-bookworm", MIRROR_IMAGES["node"], OFFICIAL_IMAGES["node"]}
    assert plan.install_commands == ["npm ci"]
    assert plan.build_commands == ["npm run build"]


def test_sandbox_yaml_strong_override_build_plan(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"scripts":{"start":"node index.js"}}', encoding="utf-8")
    (tmp_path / "sandbox.yaml").write_text(
        "language: Python\nprotocol: cli\nimage: python:3.12-slim\ninstall:\n  - pip install demo\nbuild:\n  - python -m compileall .\nstart: python custom.py\n",
        encoding="utf-8",
    )

    plan = _selected_plan(tmp_path)

    assert plan.source == "sandbox_yaml"
    assert plan.base_image == "python:3.12-slim"
    assert plan.install_commands == ["pip install demo"]
    assert plan.build_commands == ["python -m compileall ."]
    assert plan.start_command == "python custom.py"


def test_langgraph_json_generates_monorepo_build_plan(tmp_path: Path) -> None:
    project = tmp_path / "all_projects" / "project_one"
    agent = project / "my_agent"
    agent.mkdir(parents=True)
    (tmp_path / "langgraph.json").write_text(
        '{"graphs":{"first":"./all_projects/project_one/my_agent/main.py:graph"}}',
        encoding="utf-8",
    )
    (project / "pyproject.toml").write_text(
        "[tool.poetry]\nname='x'\nversion='0.1.0'\n[tool.poetry.dependencies]\npython='>=3.10,<3.13'\nlanggraph='^0.2.0'\n",
        encoding="utf-8",
    )
    (agent / "main.py").write_text("graph = object()\n", encoding="utf-8")

    profile, _, _ = scan_project(tmp_path)

    assert profile.selected_adapter is not None
    assert profile.selected_adapter["name"] == "langgraph:first"
    plan = _selected_plan(tmp_path)
    assert plan.framework == "LangGraph"
    assert any("cd all_projects/project_one" in command for command in plan.install_commands)
    assert "LANGGRAPH_GRAPH_LOADED first" in (plan.start_command or "")


def test_go_cmd_main_generates_cli_build_plan(tmp_path: Path) -> None:
    cmd = tmp_path / "cmd" / "chatgpt"
    cmd.mkdir(parents=True)
    (tmp_path / "go.mod").write_text("module example.com/agent\n\ngo 1.24.1\n", encoding="utf-8")
    (cmd / "main.go").write_text(
        "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"agent\") }\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text("A Go CLI agent using Cobra and OpenAI tools.\n", encoding="utf-8")

    profile, _, _ = scan_project(tmp_path)

    assert profile.selected_adapter is not None
    assert profile.selected_adapter["name"] == "go-plan:cmd/chatgpt"
    plan = _selected_plan(tmp_path)
    assert plan.language == "Go"
    assert plan.base_image in {"aegisagent-go:1.24-bookworm", MIRROR_IMAGES["go"], OFFICIAL_IMAGES["go"]}
    assert any("go build -o /tmp/aegisagent-chatgpt ./cmd/chatgpt" in command for command in plan.install_commands)
    assert 'SANDBOX_CLI_INPUT' in (plan.start_command or "")


def test_docker_registry_connectivity_failure_is_network_timeout() -> None:
    failure_class, reason, fix = classify_build_failure(
        'failed to fetch oauth token: Post "https://auth.docker.io/token": '
        "dial tcp 157.240.9.36:443: connectex: A connection attempt failed"
    )

    assert failure_class == "network_timeout"
    assert "network" in reason.lower()
    assert "Retry" in fix


def test_native_system_dependency_failure_is_system_package_missing() -> None:
    failure_class, reason, fix = classify_build_failure(
        "The system library `dbus-1` required by crate `libdbus-sys` was not found. "
        "pkg-config exited with status code 1. One possible solution is to install libdbus-1-dev and pkg-config."
    )

    assert failure_class == "system_package_missing"
    assert "native dependency" in reason
    assert "system_packages" in fix


def test_java_maven_dockerfile_layers_manifest_and_persists_local_repo(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text("<project />\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    plan = BuildPlan(
        plan_id="java",
        language="Java",
        framework="Spring",
        protocol="http",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        install_commands=[
            "mvn -Dmaven.repo.local=/workspace/.sandbox_deps/m2 -q -DskipTests dependency:go-offline",
            "mvn -Dmaven.repo.local=/workspace/.sandbox_deps/m2 -q -DskipTests package",
        ],
    )

    dockerfile = deployment._generated_dockerfile(tmp_path, plan)

    assert dockerfile.index("COPY pom.xml ./") < dockerfile.index("COPY . /workspace")
    assert "--mount=type=cache" not in dockerfile
    assert dockerfile.index("dependency:go-offline") < dockerfile.index("COPY . /workspace")
    assert dockerfile.index("COPY . /workspace") < dockerfile.index("-DskipTests package")


def test_java_gradle_dockerfile_layers_manifest_before_sources(tmp_path: Path) -> None:
    (tmp_path / "build.gradle.kts").write_text("plugins { java }\n", encoding="utf-8")
    (tmp_path / "settings.gradle.kts").write_text("rootProject.name = \"agent\"\n", encoding="utf-8")
    (tmp_path / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (tmp_path / "gradle").mkdir()
    plan = BuildPlan(
        plan_id="java-gradle",
        language="Java",
        framework="Spring",
        protocol="http",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        install_commands=[
            "./gradlew --no-daemon dependencies >/dev/null || true",
            "./gradlew --no-daemon build -x test",
        ],
        start_command="java -jar build/libs/agent.jar",
    )

    dockerfile = deployment._generated_dockerfile(tmp_path, plan)

    assert dockerfile.index("COPY build.gradle.kts ./") < dockerfile.index("COPY . /workspace")
    assert dockerfile.index("COPY gradle ./gradle") < dockerfile.index("COPY . /workspace")
    assert dockerfile.index("dependencies") < dockerfile.index("COPY . /workspace")
    assert dockerfile.index("COPY . /workspace") < dockerfile.index("build -x test")


def test_build_cache_key_ignores_runtime_start_command(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text("<project />\n", encoding="utf-8")
    first = BuildPlan(
        plan_id="one",
        language="Java",
        framework="Spring",
        protocol="http",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        install_commands=["mvn -q dependency:go-offline"],
        start_command="java -jar one.jar",
    )
    second = BuildPlan(
        plan_id="two",
        language="Java",
        framework="Spring",
        protocol="cli",
        base_image="maven:3.9-eclipse-temurin-21",
        workdir="/workspace",
        install_commands=["mvn -q dependency:go-offline"],
        start_command="java -jar two.jar",
    )

    assert deployment._cache_key(tmp_path, first) == deployment._cache_key(tmp_path, second)
