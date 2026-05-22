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

