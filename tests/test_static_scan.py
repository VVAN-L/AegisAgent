from __future__ import annotations

from pathlib import Path

from agent_sandbox.static_scan import scan_project


def test_static_scan_detects_python_secret_and_shell(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("openai\n", encoding="utf-8")
    (tmp_path / "main.py").write_text(
        "import os, subprocess\nprint(os.getenv('OPENAI_API_KEY'))\nsubprocess.run(['echo','x'])\n",
        encoding="utf-8",
    )

    profile, findings, bundle = scan_project(tmp_path)

    assert "Python" in profile.languages
    assert "main.py" in profile.entrypoints
    categories = {finding.category for finding in findings}
    assert "secret_access" in categories
    assert "shell_execution" in categories
    assert bundle["profile"]["languages"]


def test_sandbox_yaml_creates_high_confidence_candidate(tmp_path: Path) -> None:
    (tmp_path / "sandbox.yaml").write_text(
        "protocol: cli\nstart: python custom.py\ninstall: []\n",
        encoding="utf-8",
    )
    (tmp_path / "custom.py").write_text("print('ok')", encoding="utf-8")

    profile, _, _ = scan_project(tmp_path)

    assert profile.sandbox_yaml is not None
    assert profile.run_candidates[0]["kind"] == "sandbox_yaml"
    assert profile.run_candidates[0]["start"] == "python custom.py"
    assert len(profile.adapter_matches) == 1


def test_static_scan_detects_crewai_and_adapter(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\ndependencies=['crewai']\n", encoding="utf-8")
    (tmp_path / "crew.py").write_text("print('crew')", encoding="utf-8")
    (tmp_path / "agents.yaml").write_text("researcher: {}\n", encoding="utf-8")
    (tmp_path / "tasks.yaml").write_text("task: {}\n", encoding="utf-8")

    profile, _, _ = scan_project(tmp_path)

    assert "CrewAI" in profile.frameworks
    assert profile.selected_adapter is not None
    assert profile.selected_adapter["name"] == "python-crewai"


def test_static_scan_detects_mcp_node_adapter(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"@modelcontextprotocol/sdk":"latest"},"scripts":{"start":"node index.js"}}',
        encoding="utf-8",
    )
    (tmp_path / "index.js").write_text("console.log('mcp')", encoding="utf-8")

    profile, _, _ = scan_project(tmp_path)

    assert "MCP" in profile.frameworks
    assert profile.selected_adapter is not None
    assert profile.selected_adapter["protocol"] == "mcp"
