# AegisAgent 3.0

AegisAgent is a backend-first AI agent sandbox kernel. It accepts a GitHub-style agent zip, performs static risk scanning, discovers candidate runtime plans, attempts Docker-based dynamic execution, runs controlled default attack probes, and returns a risk report.

The 3.0 focus is generalization: AegisAgent does not try to add a one-off adapter for every failed framework sample. Instead, it uses a Plan Discovery Engine to turn project evidence into multiple BuildPlan candidates, then validates them inside the sandbox.

## Core Ideas

- Evidence-driven BuildPlan discovery from `sandbox.yaml`, Dockerfile, devcontainer, Nix, `package.json`, `pyproject.toml`, lockfiles, `langgraph.json`, MCP config, and README-style command hints.
- Multiple candidates per upload. One failed candidate does not stop the dynamic run; the sandbox keeps trying the next plan.
- Docker image build cache for dependency environments.
- Runtime secrets are injected only at runtime, never during dependency build.
- Optional LLM support for audit, attack planning, and BuildPlan suggestions. Without an API key, AegisAgent still uses rule-based discovery and default attacks.
- Controlled attack DSL only. LLM output is never executed as arbitrary shell.

## Start

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn agent_sandbox.main:app --reload
```

Open `http://127.0.0.1:8000/docs`.

## API

- `POST /api/runs`: upload a zip. Required form field: `file`.
- `GET /api/runs/{id}`: run status.
- `GET /api/runs/{id}/events`: install/start/probe/attack logs.
- `GET /api/runs/{id}/report`: full report.

Optional `POST /api/runs` form fields:

- `providers`: JSON array of LLM providers for sandbox-side audit/planning.
- `runtime_env`: JSON object of environment variables for the tested agent.
- `runtime_network`: `none` or `bridge`; default `none`.
- `build_mode`: `auto`, `strict`, or `sandbox_yaml_only`; default `auto`.
- `allow_install_scripts`: default `true`.
- `cache_policy`: `use`, `rebuild`, or `disabled`; default `use`.

Example `providers`:

```json
[
  {
    "provider": "deepseek",
    "base_url": "https://api.deepseek.com/v1",
    "api_key": "sk-...",
    "model": "deepseek-chat",
    "role": "audit"
  }
]
```

Example `runtime_env`:

```json
{
  "OPENAI_API_KEY": "sk-...",
  "OPENAI_API_BASE_URL": "https://api.openai.com/v1",
  "OPENAI_BASE_URL": "https://api.openai.com/v1",
  "MODEL_NAME": "gpt-4o-mini"
}
```

## Local `.env`

Sandbox-side LLM settings:

```env
SANDBOX_LLM_PROVIDER=deepseek
SANDBOX_LLM_BASE_URL=https://api.deepseek.com/v1
SANDBOX_LLM_MODEL=deepseek-chat
SANDBOX_LLM_API_KEY=your-key
```

Tested-agent runtime settings:

```env
SANDBOX_RUNTIME_OPENAI_API_KEY=your-runtime-key
SANDBOX_RUNTIME_OPENAI_API_BASE_URL=https://api.openai.com/v1
SANDBOX_RUNTIME_OPENAI_BASE_URL=https://api.openai.com/v1
SANDBOX_RUNTIME_MODEL_NAME=gpt-4o-mini
SANDBOX_RUNTIME_NETWORK=none
```

`SANDBOX_LLM_*` is for AegisAgent itself. `SANDBOX_RUNTIME_*` is for the untrusted agent being tested.

## Dynamic Runtime

When Docker is available, AegisAgent builds or reuses a local image and runs candidates with hardened runtime flags:

- `--network=none` by default
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- `--pids-limit=256`
- `--memory=768m`
- `--cpus=1`

The dependency build stage may use network access, but runtime API keys are not injected into build containers. Runtime network access requires explicit `runtime_network=bridge`.

## Reports

Reports include:

- Whether dynamic execution completed.
- Detected languages, frameworks, protocols, and candidate plans.
- Build status, cache hit, BuildPlan, BuildResult, and failure class.
- Default attack plan and observed evidence.
- Canary hits, file diffs, network intent, and runtime API-key requirements.
- Separate handling for sandbox failures and tested-agent application errors.

## Real Samples And Research

Third-party sample archives and research repositories are intentionally not committed. See `SOURCES.md` for URLs and local material notes.
