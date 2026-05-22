from __future__ import annotations

from pathlib import Path

from agent_sandbox.deployment import BuildOptions, create_build_plan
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
