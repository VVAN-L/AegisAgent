from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from agent_sandbox.ingest import IngestError, _fs_path, safe_extract_zip, safe_rmtree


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


def test_safe_extract_handles_long_paths(tmp_path: Path) -> None:
    zip_path = tmp_path / "long-path.zip"
    long_name = "please-do-not-open-an-issue-here--instead--open-an-issue-in-the-main-repository--https---github-com-example-example-issues-new-choose.md"
    member = f"repo/.github/ISSUE_TEMPLATE/{long_name}"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr(member, "template")

    result = safe_extract_zip(zip_path, tmp_path / ("work-" + "x" * 80))

    assert result.file_count == 1
    extracted = result.root_dir / ".github" / "ISSUE_TEMPLATE" / long_name
    with open(_fs_path(extracted), encoding="utf-8") as handle:
        assert handle.read() == "template"
    safe_rmtree(result.extract_dir)
    assert not result.extract_dir.exists()
