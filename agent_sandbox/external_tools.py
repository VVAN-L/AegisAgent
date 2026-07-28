from __future__ import annotations

import os
import shutil
import sys
from functools import lru_cache
from pathlib import Path


_WINDOWS_EXTENSIONS = (".exe", ".cmd", ".bat", "") if os.name == "nt" else ("",)
_KNOWN_WINGET_PACKAGES = {
    "syft": ("Anchore.Syft",),
    "trivy": ("AquaSecurity.Trivy",),
    "pack": ("buildpacks.pack",),
}
_KNOWN_USER_DIRS = {
    "nixpacks": (Path(".nixpacks") / "bin",),
}


def resolve_executable(name: str) -> str | None:
    """Resolve optional external tools from PATH and common per-user installs."""

    return _resolve_executable_cached(name.lower())


def executable_command(name: str) -> str:
    return resolve_executable(name) or name


def tool_available(name: str) -> bool:
    return resolve_executable(name) is not None


def ensure_tool_paths(names: list[str] | tuple[str, ...]) -> None:
    dirs = []
    for name in names:
        executable = resolve_executable(name)
        if executable:
            dirs.append(str(Path(executable).parent))
    _prepend_path_dirs(dirs)


@lru_cache(maxsize=64)
def _resolve_executable_cached(name: str) -> str | None:
    env_override = _env_tool_override(name)
    if env_override:
        return env_override

    found = shutil.which(name)
    if found:
        return str(Path(found))

    for candidate in _candidate_paths(name):
        if candidate.is_file():
            return str(candidate)
    return None


def _env_tool_override(name: str) -> str | None:
    key = "AGENT_SANDBOX_TOOL_" + "".join(ch if ch.isalnum() else "_" for ch in name).upper()
    value = os.getenv(key)
    if value and Path(value).is_file():
        return str(Path(value))
    return None


def _candidate_paths(name: str) -> list[Path]:
    candidates: list[Path] = []
    base_names = _with_windows_extensions(name)
    for directory in _candidate_dirs(name):
        for base_name in base_names:
            candidates.append(directory / base_name)
    for package_dir in _winget_package_dirs(name):
        for base_name in base_names:
            candidates.extend(package_dir.rglob(base_name))
    return candidates


def _candidate_dirs(name: str) -> list[Path]:
    dirs: list[Path] = []
    user_profile = Path.home()
    appdata = Path(os.getenv("APPDATA") or (user_profile / "AppData" / "Roaming"))
    local_appdata = Path(os.getenv("LOCALAPPDATA") or (user_profile / "AppData" / "Local"))

    explicit_dirs = os.getenv("AGENT_SANDBOX_TOOL_DIRS", "")
    for item in explicit_dirs.split(os.pathsep):
        if item.strip():
            dirs.append(Path(item.strip()))

    dirs.append(Path(__file__).resolve().parent / "tool_wrappers")
    dirs.extend(Path(item) for item in os.getenv("PATH", "").split(os.pathsep) if item)
    dirs.extend(appdata.glob("Python/Python*/Scripts"))
    dirs.extend(local_appdata.glob("Programs/Python/Python*/Scripts"))
    dirs.append(local_appdata / "Microsoft" / "WinGet" / "Links")
    for relative in _KNOWN_USER_DIRS.get(name, ()):
        dirs.append(user_profile / relative)
    return _unique_existing_dirs(dirs)


def _winget_package_dirs(name: str) -> list[Path]:
    local_appdata = Path(os.getenv("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    root = local_appdata / "Microsoft" / "WinGet" / "Packages"
    prefixes = _KNOWN_WINGET_PACKAGES.get(name, ())
    if not root.exists() or not prefixes:
        return []
    dirs: list[Path] = []
    for prefix in prefixes:
        dirs.extend(path for path in root.glob(f"{prefix}_*") if path.is_dir())
    return dirs


def _with_windows_extensions(name: str) -> list[str]:
    path = Path(name)
    if path.suffix:
        return [name]
    return [f"{name}{suffix}" for suffix in _WINDOWS_EXTENSIONS]


def _unique_existing_dirs(items: list[Path]) -> list[Path]:
    seen: set[str] = set()
    result: list[Path] = []
    for item in items:
        try:
            resolved = item.expanduser().resolve()
        except OSError:
            continue
        key = str(resolved).lower() if os.name == "nt" else str(resolved)
        if key in seen or not resolved.is_dir():
            continue
        seen.add(key)
        result.append(resolved)
    return result


def _prepend_path_dirs(dirs: list[str]) -> None:
    if not dirs:
        return
    current = os.getenv("PATH", "")
    parts = [part for part in current.split(os.pathsep) if part]
    seen = {part.lower() if os.name == "nt" else part for part in parts}
    additions = []
    for directory in dirs:
        key = directory.lower() if os.name == "nt" else directory
        if key not in seen:
            additions.append(directory)
            seen.add(key)
    if additions:
        os.environ["PATH"] = os.pathsep.join([*additions, *parts])


def describe_tools(names: list[str] | tuple[str, ...]) -> dict[str, str | None]:
    return {name: resolve_executable(name) for name in names}


if sys.platform == "win32":
    ensure_tool_paths(("syft", "trivy", "pip-audit", "pack", "nixpacks"))
