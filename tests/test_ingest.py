from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from agent_sandbox.ingest import IngestError, safe_extract_zip


def test_safe_extract_rejects_path_traversal(tmp_path: Path) -> None:
    zip_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("../evil.txt", "bad")

    with pytest.raises(IngestError):
        safe_extract_zip(zip_path, tmp_path / "work")


def test_safe_extract_finds_single_root(tmp_path: Path) -> None:
    zip_path = tmp_path / "agent.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("repo/main.py", "print('hi')")

    result = safe_extract_zip(zip_path, tmp_path / "work")

    assert result.file_count == 1
    assert result.root_dir.name == "repo"

