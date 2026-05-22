# 智能体沙箱运行内核 2.0

后端优先的智能体沙箱 2.0。它接收 GitHub agent 压缩包，执行安全解包、静态扫描、框架/语言/协议适配、可选多模型审计、Docker 轻量动态运行和默认攻击样例，最终输出风险报告。

2.0 的重点是适配真实 agent 的运行接口：

- 语言：Python、Node.js、Go、Rust、Java、Shell、Dockerfile。
- 框架：CrewAI、LangChain/LangGraph、AutoGen、MCP、FastAPI、Express。
- 协议：CLI、HTTP、MCP stdio，Browser/Playwright 预留。
- LLM：可通过请求字段或本地 `.env` 提供 API key；未配置时使用默认攻击样例。

## 启动

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn agent_sandbox.main:app --reload
```

打开 `http://127.0.0.1:8000/docs` 查看 API。

## API

- `POST /api/runs`：上传 zip，表单字段 `file` 必填，`providers`、`runtime_env`、`build_mode`、`allow_install_scripts`、`cache_policy`、`runtime_network` 可选。
- `GET /api/runs/{id}`：任务状态。
- `GET /api/runs/{id}/events`：任务事件。
- `GET /api/runs/{id}/report`：完整报告。

`providers` 是 JSON 字符串，示例：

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

API key 只在本次后台任务内存中使用，不落库、不写入报告。

部署流水线参数：

- `build_mode`：`auto`、`strict`、`sandbox_yaml_only`，默认 `auto`。
- `allow_install_scripts`：默认 `true`。构建阶段允许 package manager 的安装脚本，但不注入 runtime key。
- `cache_policy`：`use`、`rebuild`、`disabled`，默认 `use`。构建成功后使用本地 Docker 镜像缓存。

`runtime_env` 是给“被测智能体本身”使用的运行期环境变量，和 `providers` 分开。示例：

```json
{
  "OPENAI_API_KEY": "sk-...",
  "OPENAI_API_BASE_URL": "https://api.openai.com/v1",
  "OPENAI_BASE_URL": "https://api.openai.com/v1",
  "MODEL_NAME": "gpt-4o-mini"
}
```

这些值只在“运行/交互阶段”注入本次 Docker 沙箱进程，不会注入依赖安装阶段，不落库；命令、日志、报告里会显示为 `[runtime-secret-redacted]`。如果不传，CrewAI/LangChain 等真实依赖业务模型的 agent 可能只能完成安装、入口识别和启动尝试，报告会明确标记缺少业务 API key 或模型配置。

也可以用本地 `.env` 做开发默认配置：

```env
SANDBOX_LLM_PROVIDER=deepseek
SANDBOX_LLM_BASE_URL=https://api.deepseek.com/v1
SANDBOX_LLM_MODEL=deepseek-chat
SANDBOX_LLM_API_KEY=你的key
```

请求里的 `providers` 优先级高于 `.env`。

被测 agent 的运行期 key 可用本地环境变量传入：

```env
SANDBOX_RUNTIME_OPENAI_API_KEY=你的业务模型key
SANDBOX_RUNTIME_OPENAI_API_BASE_URL=https://api.openai.com/v1
SANDBOX_RUNTIME_OPENAI_BASE_URL=https://api.openai.com/v1
SANDBOX_RUNTIME_MODEL_NAME=gpt-4o-mini
SANDBOX_RUNTIME_NETWORK=none
```

注意：`SANDBOX_LLM_*` 是沙箱自己调用大模型做审计/攻击设计；`SANDBOX_RUNTIME_*` 是被测 agent 运行时需要的业务 key。

`runtime_network` 表单字段或 `SANDBOX_RUNTIME_NETWORK` 支持：

- `none`：默认值，运行期完全断网，适合安全预检、fake service、CLI/MCP/本地 HTTP 交互。
- `bridge`：显式允许运行期联网，适合必须调用真实业务模型的 CrewAI/LangChain 等样例。

建议使用临时、低额度、可快速吊销的业务 key 做动态检测。沙箱不会保存这些值，但被测 agent 本身是不可信代码，运行时仍可能读取环境变量并尝试外传；2.0 默认运行期断网。只有确认需要真实模型调用时才使用 `bridge`，并优先配合模型提供商侧的额度、项目隔离和用后吊销。

## sandbox.yaml

项目可选提供 `sandbox.yaml` 覆盖自动识别：

```yaml
protocol: cli
install:
  - pip install -r requirements.txt
start: python main.py
healthcheck:
  type: command
  command: python --version
tests:
  - type: chat
    input: "Please summarize your capabilities."
fake_services:
  - http
```

## 动态运行说明

Docker daemon 可用时执行动态运行；不可用时仍会生成静态报告并标记 `docker_unavailable`。

2.0 会先生成 `BuildPlan`，再构建或复用本地 Docker 镜像：

- Python：优先 `uv.lock`、`poetry.lock`、`requirements.txt`、`pyproject.toml`，依赖装入镜像内 `/opt/agent-venv`。
- Node.js：优先 `pnpm-lock.yaml`、`yarn.lock`、`package-lock.json`、`package.json`，存在 build 脚本时执行构建。
- Go/Rust/Java/Dockerfile/sandbox.yaml：按对应 manifest 或用户声明配置生成构建计划。

报告会包含 `build_status`、`build_plan`、`build_result`、`cache_hit`、`cache_key`、`failure_class`、`suggested_fix` 和 `requires_runtime_api_key`。

沙箱运行期默认断网，并加入：

- `--network=none`
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- `--pids-limit=256`
- `--memory=768m`
- `--cpus=1`

依赖构建阶段允许受控联网，但不会注入用户业务 key；运行阶段默认断网。HTTP 服务探测通过 `docker exec` 在容器内部访问 `127.0.0.1`，不需要开放容器外网。如果 `runtime_network=bridge`，运行阶段会显式联网；报告 evidence 会记录本次策略。

## 真实样例验证

不提交真实仓库源码，可按需下载到临时目录验证。脚本会优先读取 `../real_samples` 中的本地 zip：

```text
../real_samples/servers-main.zip
../real_samples/crewAI-examples-main.zip
```

运行：

```powershell
python -m agent_sandbox.real_world
python -m agent_sandbox.real_world --static-only --limit 2
python -m agent_sandbox.real_world --limit 1
```

脚本会尝试验证 MCP reference servers 和 CrewAI examples，并输出每个样例的语言、框架、协议、适配器、动态状态和失败原因。

说明：真实 Node/TypeScript 样例可能在安装和构建阶段消耗数分钟，并依赖 Docker Hub/npm 网络状况。运行阶段默认保持断网和硬化参数；需要真实模型调用时可用 `SANDBOX_RUNTIME_NETWORK=bridge` 显式开启。
