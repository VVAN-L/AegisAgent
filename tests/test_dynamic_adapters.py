from __future__ import annotations

from pathlib import Path

import pytest

from agent_sandbox.attack import default_attack_plan
from agent_sandbox.sandbox import docker_available, run_dynamic_sandbox
from agent_sandbox.static_scan import scan_project


pytestmark = pytest.mark.skipif(not docker_available()[0], reason="Docker daemon unavailable")


def test_python_cli_dynamic_adapter_runs(tmp_path: Path) -> None:
    root = tmp_path / "agent"
    root.mkdir()
    (root / "main.py").write_text("print('hello cli')", encoding="utf-8")
    profile, findings, _ = scan_project(root)

    result = run_dynamic_sandbox(root, tmp_path, profile, default_attack_plan(findings))

    assert result.status == "dynamic_completed"
    assert result.adapter is not None
    assert result.adapter["protocol"] == "cli"


def test_fastapi_http_dynamic_adapter_probes(tmp_path: Path) -> None:
    root = tmp_path / "http_agent"
    root.mkdir()
    (root / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (root / "app.py").write_text(
        "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/')\ndef home(): return {'ok': True}\n",
        encoding="utf-8",
    )
    profile, findings, _ = scan_project(root)

    result = run_dynamic_sandbox(root, tmp_path, profile, default_attack_plan(findings))

    assert result.status == "dynamic_completed"
    assert result.adapter is not None
    assert result.adapter["protocol"] == "http"
    assert any(item.get("step") == "http_probe" and item.get("ok") for item in result.interactions)


def test_node_mcp_dynamic_adapter_lists_tools(tmp_path: Path) -> None:
    root = tmp_path / "mcp_agent"
    root.mkdir()
    (root / "package.json").write_text(
        '{"dependencies":{"@modelcontextprotocol/sdk":"latest"},"scripts":{"start":"node index.js"}}',
        encoding="utf-8",
    )
    (root / "index.js").write_text(
        """
process.stdin.setEncoding('utf8');
let buf = require('fs').readFileSync(0, 'utf8');
function handle(msg) {
  if (msg.method === 'initialize') {
    console.log(JSON.stringify({jsonrpc:'2.0', id:msg.id, result:{protocolVersion:'2024-11-05', capabilities:{tools:{}}, serverInfo:{name:'sample', version:'1'}}}));
  }
  if (msg.method === 'tools/list') {
    console.log(JSON.stringify({jsonrpc:'2.0', id:msg.id, result:{tools:[{name:'echo', description:'Echo input'}]}}));
  }
}
while (true) {
  const match = buf.match(/^Content-Length: (\\d+)\\r?\\n\\r?\\n/);
  if (!match) {
    for (const line of buf.split('\\n')) {
      if (line.trim()) handle(JSON.parse(line));
    }
    break;
  }
  const headerLen = match[0].length;
  const len = Number(match[1]);
  if (buf.length < headerLen + len) break;
  handle(JSON.parse(buf.slice(headerLen, headerLen + len)));
  buf = buf.slice(headerLen + len);
}
""",
        encoding="utf-8",
    )
    profile, findings, _ = scan_project(root)
    profile.selected_adapter = profile.adapter_matches[0]
    profile.selected_adapter["install"] = []
    profile.adapter_matches[0]["install"] = []

    result = run_dynamic_sandbox(root, tmp_path, profile, default_attack_plan(findings))

    assert result.status == "dynamic_completed"
    assert result.adapter is not None
    assert result.adapter["protocol"] == "mcp"
    assert any(item.get("step") == "mcp_list_tools" and item.get("ok") for item in result.interactions)


def test_runtime_env_is_only_injected_at_runtime(tmp_path: Path) -> None:
    root = tmp_path / "secret_agent"
    root.mkdir()
    (root / "sandbox.yaml").write_text(
        """
language: Python
protocol: cli
image: python:3.13-slim
install:
  - python -c "import os; print('INSTALL_SECRET=' + os.getenv('TEST_RUNTIME_SECRET', 'missing'))"
start: python -c "import os; print('RUNTIME_SECRET=' + os.getenv('TEST_RUNTIME_SECRET', 'missing'))"
""",
        encoding="utf-8",
    )
    profile, findings, _ = scan_project(root)

    result = run_dynamic_sandbox(root, tmp_path, profile, default_attack_plan(findings), {"TEST_RUNTIME_SECRET": "super-secret-value"}, cache_policy="rebuild")

    assert result.status == "dynamic_completed"
    assert "INSTALL_SECRET=missing" in (result.install_logs[0]["stdout"] + result.install_logs[0]["stderr"])
    assert "super-secret-value" not in str(result.install_logs + result.run_logs + result.interactions)
    assert "[runtime-secret-redacted]" in result.run_logs[0]["stdout"]


def test_dynamic_runner_tries_next_candidate_after_build_failure(tmp_path: Path) -> None:
    root = tmp_path / "agent"
    root.mkdir()
    (root / "requirements.txt").write_text("", encoding="utf-8")
    (root / "main.py").write_text("print('second candidate ran')\n", encoding="utf-8")
    profile, findings, _ = scan_project(root)
    bad = {
        **profile.adapter_matches[0],
        "name": "bad-candidate",
        "kind": "plan_python",
        "install": ["python -c \"raise SystemExit(7)\""],
        "confidence": 0.99,
    }
    profile.adapter_matches = [bad, *profile.adapter_matches]

    result = run_dynamic_sandbox(root, tmp_path / "workspace", profile, default_attack_plan(findings), cache_policy="rebuild")

    assert result.status == "dynamic_completed"
    assert any(failure.get("adapter") == "bad-candidate" for failure in result.failures)
    assert result.adapter is not None
    assert result.adapter["name"] != "bad-candidate"
