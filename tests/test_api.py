from __future__ import annotations

import time
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from agent_sandbox.main import app


def test_upload_run_generates_report_without_llm(tmp_path: Path) -> None:
    zip_path = tmp_path / "agent.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("repo/main.py", "import os\nprint('hello')\nprint(os.getenv('OPENAI_API_KEY'))\n")

    client = TestClient(app)
    with zip_path.open("rb") as fh:
        response = client.post("/api/runs", files={"file": ("agent.zip", fh, "application/zip")})

    assert response.status_code == 200
    run_id = response.json()["id"]

    for _ in range(30):
        status = client.get(f"/api/runs/{run_id}").json()
        if status["status"] in {"completed", "failed"}:
            break
        time.sleep(0.05)

    report_response = client.get(f"/api/runs/{run_id}/report")
    assert report_response.status_code == 200
    report = report_response.json()
    assert report["llm_status"] == "llm_disabled"
    assert report["profile"]["languages"]
    assert report["dynamic_status"] in {"dynamic_completed", "dynamic_failed", "docker_unavailable", "static_only"}

