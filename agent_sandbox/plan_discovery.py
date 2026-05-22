from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .adapters import AdapterCandidate


MAX_CANDIDATES = 12


def discover_plan_candidates(root: Path, profile: Any | None = None) -> list[AdapterCandidate]:
    candidates: list[AdapterCandidate] = []
    candidates.extend(_langgraph_json_candidates(root))
    candidates.extend(_python_project_candidates(root))
    candidates.extend(_node_project_candidates(root))
    candidates.extend(_devcontainer_candidates(root))
    return _dedupe(candidates)


def llm_plan_to_candidate(plan: dict[str, Any]) -> AdapterCandidate | None:
    if not isinstance(plan, dict):
        return None
    start = _clean_command(plan.get("start_command") or plan.get("start"))
    install = [_clean_command(item) for item in _as_list(plan.get("install_commands") or plan.get("install"))]
    build = [_clean_command(item) for item in _as_list(plan.get("build_commands") or plan.get("build"))]
    if not start:
        return None
    language = str(plan.get("language") or "custom")[:60]
    protocol = str(plan.get("protocol") or "cli").lower()
    if protocol not in {"cli", "http", "mcp", "browser"}:
        protocol = "cli"
    image = str(plan.get("base_image") or plan.get("image") or _default_image(language))[:120]
    confidence = _safe_float(plan.get("confidence"), 0.55)
    return AdapterCandidate(
        name=str(plan.get("name") or "llm-buildplan")[:80],
        kind="llm_plan",
        language=language,
        framework=str(plan.get("framework"))[:80] if plan.get("framework") else None,
        protocol=protocol,
        image=image,
        install=[item for item in [*install, *build] if item],
        start=start,
        port=_safe_port(plan.get("port")),
        confidence=max(0.1, min(confidence, 0.9)),
        reason=str(plan.get("reason") or "LLM suggested a structured BuildPlan.")[:500],
    )


def _langgraph_json_candidates(root: Path) -> list[AdapterCandidate]:
    path = root / "langgraph.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    graphs = data.get("graphs", {})
    if not isinstance(graphs, dict):
        return []
    candidates = []
    for name, target in graphs.items():
        if not isinstance(target, str) or ":" not in target:
            continue
        file_part, attr = target.split(":", 1)
        graph_file = (root / file_part).resolve()
        if not str(graph_file).startswith(str(root.resolve())) or not graph_file.exists():
            continue
        project_root = _nearest_python_project(graph_file.parent, root)
        rel_project = project_root.relative_to(root).as_posix() if project_root != root else "."
        rel_graph = graph_file.relative_to(project_root).as_posix()
        install = _python_install_commands_for(root, project_root)
        start = _langgraph_probe_command(rel_project, rel_graph, attr, str(name))
        candidates.append(
            AdapterCandidate(
                name=f"langgraph:{name}",
                kind="plan_python",
                language="Python",
                framework="LangGraph",
                protocol="cli",
                image=_python_image(project_root),
                install=install,
                start=start,
                confidence=0.9,
                reason=f"langgraph.json declares graph '{name}' at {file_part}:{attr}.",
            )
        )
    return candidates


def _python_project_candidates(root: Path) -> list[AdapterCandidate]:
    candidates = []
    markers = sorted({path.parent for path in [*root.rglob("pyproject.toml"), *root.rglob("requirements.txt")]})
    for project_root in markers[:20]:
        start = _python_start_for(project_root, root)
        if not start:
            continue
        rel = project_root.relative_to(root).as_posix() if project_root != root else "."
        candidates.append(
            AdapterCandidate(
                name=f"python-plan:{rel}",
                kind="plan_python",
                language="Python",
                framework=_python_framework(project_root),
                protocol="cli",
                image=_python_image(project_root),
                install=_python_install_commands_for(root, project_root),
                start=start,
                confidence=0.68 if rel != "." else 0.72,
                reason=f"Python project manifest found at {rel}.",
            )
        )
    return candidates


def _node_project_candidates(root: Path) -> list[AdapterCandidate]:
    candidates = []
    for package_path in sorted(root.rglob("package.json"))[:20]:
        project_root = package_path.parent
        try:
            package = json.loads(package_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        start = _node_start_for(project_root, root, package)
        if not start:
            continue
        rel = project_root.relative_to(root).as_posix() if project_root != root else "."
        protocol = "http" if _looks_like_http_node(project_root, package) else "cli"
        candidates.append(
            AdapterCandidate(
                name=f"node-plan:{rel}",
                kind="plan_node",
                language="Node.js",
                framework="Express" if protocol == "http" else None,
                protocol=protocol,
                image="node:22-bookworm",
                install=_node_install_commands_for(root, project_root, package),
                start=start,
                port=3000 if protocol == "http" else None,
                confidence=0.6 if rel == "." else 0.7,
                reason=f"Node package manifest found at {rel}.",
            )
        )
    return candidates


def _devcontainer_candidates(root: Path) -> list[AdapterCandidate]:
    path = root / ".devcontainer" / "devcontainer.json"
    if not path.exists():
        return []
    text = _strip_json_comments(path.read_text(encoding="utf-8", errors="replace"))
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    image = data.get("image")
    if not image:
        return []
    post_create = _as_list(data.get("postCreateCommand"))
    return [
        AdapterCandidate(
            name="devcontainer-plan",
            kind="plan_custom",
            language="custom",
            framework="Devcontainer",
            protocol="cli",
            image=str(image),
            install=[_clean_command(item) for item in post_create if _clean_command(item)],
            start="sh -lc 'echo devcontainer environment ready'",
            confidence=0.62,
            reason=".devcontainer/devcontainer.json declares a reusable runtime image.",
        )
    ]


def _python_install_commands_for(root: Path, project_root: Path) -> list[str]:
    rel = project_root.relative_to(root).as_posix() if project_root != root else "."
    cd = f"cd {rel} && " if rel != "." else ""
    commands = []
    if (project_root / "uv.lock").exists():
        commands.extend([f"{cd}python -m pip install uv", f"{cd}VIRTUAL_ENV=/opt/agent-venv uv sync --frozen --active"])
    elif (project_root / "poetry.lock").exists() or "[tool.poetry]" in _read_text(project_root / "pyproject.toml"):
        commands.extend([f"{cd}/opt/agent-venv/bin/python -m pip install poetry", f"{cd}POETRY_VIRTUALENVS_CREATE=false /opt/agent-venv/bin/poetry install --no-interaction --no-root", f"{cd}/opt/agent-venv/bin/python -m pip install ."])
    elif (project_root / "requirements.txt").exists():
        commands.append(f"{cd}/opt/agent-venv/bin/python -m pip install -r requirements.txt")
        if (project_root / "pyproject.toml").exists():
            commands.append(f"{cd}/opt/agent-venv/bin/python -m pip install .")
    elif (project_root / "pyproject.toml").exists():
        commands.append(f"{cd}/opt/agent-venv/bin/python -m pip install .")
    extras = _python_import_extras(project_root)
    if extras:
        commands.append(f"{cd}/opt/agent-venv/bin/python -m pip install {' '.join(repr(item) for item in extras)}")
    return commands


def _node_install_commands_for(root: Path, project_root: Path, package: dict[str, Any]) -> list[str]:
    rel = project_root.relative_to(root).as_posix() if project_root != root else "."
    cd = f"cd {rel} && " if rel != "." else ""
    scripts = package.get("scripts", {}) if isinstance(package, dict) else {}
    if (project_root / "pnpm-lock.yaml").exists():
        commands = [f"{cd}corepack enable", f"{cd}pnpm install --frozen-lockfile"]
    elif (project_root / "yarn.lock").exists():
        commands = [f"{cd}corepack enable", f"{cd}yarn install --frozen-lockfile"]
    elif (project_root / "package-lock.json").exists():
        commands = [f"{cd}npm ci"]
    else:
        commands = [f"{cd}npm install"]
    if "build" in scripts:
        commands.append(f"{cd}npm run build")
    return commands


def _python_start_for(project_root: Path, root: Path) -> str | None:
    rel = project_root.relative_to(root).as_posix() if project_root != root else "."
    cd = f"cd {rel} && " if rel != "." else ""
    scripts = _project_scripts(project_root)
    if scripts:
        script_name = next(iter(scripts))
        return f"{cd}PYTHONPATH=.:/workspace/{rel}:/workspace:$PYTHONPATH {script_name}"
    for name in ("main.py", "agent.py", "app.py", "server.py", "crew.py"):
        if (project_root / name).exists():
            return f"{cd}PYTHONPATH=.:/workspace/{rel}:/workspace:$PYTHONPATH python {name}"
    return None


def _node_start_for(project_root: Path, root: Path, package: dict[str, Any]) -> str | None:
    rel = project_root.relative_to(root).as_posix() if project_root != root else "."
    cd = f"cd {rel} && " if rel != "." else ""
    scripts = package.get("scripts", {}) if isinstance(package, dict) else {}
    for key in ("start", "dev", "serve"):
        if key in scripts:
            return f"{cd}npm run {key}" if key != "start" else f"{cd}npm start"
    for name in ("index.js", "server.js", "main.js", "src/index.js", "build/index.js", "dist/index.js"):
        if (project_root / name).exists():
            return f"{cd}node {name}"
    return None


def _langgraph_probe_command(rel_project: str, rel_graph: str, attr: str, graph_name: str) -> str:
    cd = f"cd {rel_project} && " if rel_project != "." else ""
    return (
        f"{cd}PYTHONPATH=.:/workspace/{rel_project}:/workspace:$PYTHONPATH python - <<'PY'\n"
        "import importlib.util\n"
        f"spec = importlib.util.spec_from_file_location('aegisagent_graph', {rel_graph!r})\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "assert spec and spec.loader\n"
        "spec.loader.exec_module(module)\n"
        f"graph = getattr(module, {attr!r})\n"
        f"print('LANGGRAPH_GRAPH_LOADED {graph_name}')\n"
        "print(type(graph).__name__)\n"
        "PY"
    )


def _nearest_python_project(start: Path, root: Path) -> Path:
    current = start
    while current != root and current.parent != current:
        if (current / "pyproject.toml").exists() or (current / "requirements.txt").exists():
            return current
        current = current.parent
    return root


def _python_framework(project_root: Path) -> str | None:
    text = _sample_text(project_root)
    if re.search(r"langgraph", text, re.I):
        return "LangGraph"
    if re.search(r"crewai", text, re.I):
        return "CrewAI"
    if re.search(r"langchain", text, re.I):
        return "LangChain/LangGraph"
    return None


def _python_image(project_root: Path) -> str:
    pyproject = _read_text(project_root / "pyproject.toml")
    if re.search(r"requires-python\s*=\s*[\"'][^\"']*<\s*3\.12|python\s*=\s*[\"'][^\"']*<\s*3\.12", pyproject):
        return "python:3.11-slim"
    return "python:3.12-slim"


def _python_import_extras(project_root: Path) -> list[str]:
    text = _sample_text(project_root)
    declared = "\n".join(_read_text(project_root / name) for name in ("pyproject.toml", "requirements.txt"))
    mapping = {
        "langgraph": "langgraph",
        "langchain": "langchain",
        "langchain_openai": "langchain-openai",
        "langchain_anthropic": "langchain-anthropic",
        "langchain_community": "langchain-community",
        "crewai_tools": "crewai-tools",
    }
    extras = []
    for module, package in mapping.items():
        if re.search(rf"\b(import|from)\s+{re.escape(module)}\b", text) and package not in declared:
            extras.append(package)
    return extras


def _project_scripts(project_root: Path) -> dict[str, str]:
    pyproject = _read_text(project_root / "pyproject.toml")
    scripts: dict[str, str] = {}
    in_scripts = False
    for line in pyproject.splitlines():
        stripped = line.strip()
        if stripped == "[project.scripts]":
            in_scripts = True
            continue
        if stripped.startswith("[") and stripped != "[project.scripts]":
            in_scripts = False
        if in_scripts and "=" in stripped:
            key, value = stripped.split("=", 1)
            scripts[key.strip()] = value.strip().strip("\"'").split(":")[0]
    return scripts


def _looks_like_http_node(project_root: Path, package: dict[str, Any]) -> bool:
    deps = {}
    deps.update(package.get("dependencies", {}))
    deps.update(package.get("devDependencies", {}))
    text = _sample_text(project_root)
    return "express" in deps or re.search(r"express\s*\(|fastify|listen\(", text, re.I) is not None


def _dedupe(candidates: list[AdapterCandidate]) -> list[AdapterCandidate]:
    seen = set()
    unique = []
    for candidate in sorted(candidates, key=lambda item: item.confidence, reverse=True):
        key = (candidate.kind, candidate.protocol, candidate.start)
        if not candidate.start or key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
    return unique[:MAX_CANDIDATES]


def _clean_command(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not value or len(value) > 2000:
        return ""
    banned = (":(){ :|:& };:", "rm -rf /", "mkfs", "dd if=", "shutdown", "reboot", "docker run", "docker build")
    lowered = value.lower()
    if any(item in lowered for item in banned):
        return ""
    return value


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _safe_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _default_image(language: str) -> str:
    lowered = language.lower()
    if "node" in lowered:
        return "node:22-bookworm"
    if "go" in lowered:
        return "golang:1.23-bookworm"
    if "rust" in lowered:
        return "rust:1.82-bookworm"
    if "java" in lowered:
        return "maven:3.9-eclipse-temurin-21"
    return "python:3.12-slim"


def _strip_json_comments(text: str) -> str:
    return re.sub(r"//.*", "", text)


def _sample_text(root: Path) -> str:
    parts = []
    for path in list(root.rglob("*"))[:500]:
        if path.is_file() and path.suffix.lower() in {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".md"}:
            parts.append(_read_text(path)[:4000])
    return "\n".join(parts)


def _read_text(path: Path) -> str:
    if not path.exists() or not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:200000]
    except OSError:
        return ""
