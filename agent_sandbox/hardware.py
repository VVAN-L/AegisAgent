from __future__ import annotations

import shutil
import subprocess
import re
from pathlib import Path
from typing import Any

from .schemas import HardwareRequirement
from .fs_utils import safe_walk_files


class HardwareRequirementDetector:
    def detect(self, root: Path, gpu_mode: bool = False) -> dict[str, Any]:
        requirements = _scan_hardware_markers(root)
        nvidia_smi = _command_ok(["nvidia-smi", "-L"]) if shutil.which("nvidia-smi") else None
        docker_gpus = _command_ok(["docker", "run", "--rm", "--gpus", "all", "nvidia/cuda:12.4.1-base-ubuntu22.04", "nvidia-smi"]) if gpu_mode and shutil.which("docker") else None
        toolkit = docker_gpus if gpu_mode else None
        mode_level = 2 if gpu_mode else 1 if requirements else 0
        status = "explicit_gpu" if gpu_mode else "detected_warning" if requirements else "cpu_default"
        return {
            "status": status,
            "mode_level": mode_level,
            "requirements": [item.model_dump() for item in requirements] or [HardwareRequirement(kind="cpu", required=True, mode_level=0, reason="Default CPU/fake model endpoint.").model_dump()],
            "host": {
                "nvidia_smi": nvidia_smi,
                "docker_gpus": docker_gpus,
                "nvidia_container_toolkit": toolkit,
            },
            "policy": {
                "auto_cuda_image": bool(gpu_mode),
                "default": "CPU/fake model endpoint",
                "gpu_requires_explicit_mode": True,
            },
        }


def detect_hardware_requirements(root: Path, gpu_mode: bool = False) -> dict[str, Any]:
    return HardwareRequirementDetector().detect(root, gpu_mode=gpu_mode)


def _scan_hardware_markers(root: Path) -> list[HardwareRequirement]:
    text = _sample_text(root)
    patterns = [r"\btorch\b", r"\btensorflow\b", r"\bjax\b", r"\bcupy\b", r"\bbitsandbytes\b", r"\bvllm\b", r"llama-cpp", r"\bcuda\b", r"\bcudnn\b", r"faiss-gpu", r"nvidia/cuda"]
    evidence = [{"source": "text_marker", "pattern": pattern} for pattern in patterns if re.search(pattern, text, re.I)]
    if not evidence:
        return []
    return [HardwareRequirement(kind="gpu", required=True, mode_level=1, reason="GPU/CUDA markers detected; GPU use requires explicit gpu_mode.", evidence=evidence[:20])]


def _sample_text(root: Path) -> str:
    parts = []
    files, _warnings = safe_walk_files(root, limit=500)
    for path in files:
        if path.suffix.lower() in {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".md", ".txt"} or path.name == "Dockerfile":
            try:
                parts.append(path.read_text(encoding="utf-8", errors="replace")[:4000])
            except OSError:
                pass
    return "\n".join(parts)


def _command_ok(args: list[str]) -> bool:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0
