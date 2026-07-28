# AegisAgent 适配层、构建层与启动层重构计划

## Summary

将现有 `AdapterCandidate -> BuildPlan -> Docker build -> LaunchResult` 链路重构为“项目画像驱动的 RuntimeSpec 流水线”：

```text
静态扫描 / SBOM / 框架指纹
-> RuntimeSpec 运行规格
-> BuildBackend 构建后端
-> RuntimeComposition 多服务编排
-> LaunchProvider 启动
-> ReadinessProbe 分级健康检查
-> InterfaceProfile 业务入口画像
-> 动态层 / 溯源层
```

目标不是把 AegisAgent 的智能体语义判断交给第三方工具，而是让成熟工具负责它们擅长的部分：

- **Syft / Trivy**：依赖、SBOM、系统包、漏洞和配置风险画像。
- **Nixpacks**：通用多语言自动构建计划与 OCI 镜像生成。
- **Paketo Buildpacks / pack**：标准化、安全基线更强的构建后端，可作为可选后端。
- **Docker Compose**：受控多服务编排后端。
- **AegisAgent 自身**：智能体框架识别、运行规格融合、业务入口发现、动态攻击分支选择、安全边界和证据判定。

参考来源：Nixpacks 官方说明其会匹配语言 provider 并生成包含 Nix packages、install、build、start 的构建计划；Cloud Native Buildpacks 的 `pack build` 需要 builder；Trivy 官方支持 filesystem 扫描；这些能力适合作为构建/扫描内核而不是替代智能体安全逻辑。  
来源：Nixpacks 文档 https://nixpacks.com/docs/how-it-works ，Nixpacks 配置 https://nixpacks.com/docs/configuration/file ，Buildpacks `pack build` https://buildpacks.io/docs/for-platform-operators/how-to/integrate-ci/pack/cli/pack_build/ ，Trivy filesystem https://www.trivy.dev/docs/latest/guide/references/configuration/cli/trivy_filesystem/

## Key Changes

### 1. 新增统一运行规格层

新增核心结构，作为适配层、构建层、启动层之间的唯一数据契约：

```text
RuntimeSpec
- languages
- frameworks
- package_managers
- agent_types
- primary_framework
- build_backend: internal | nixpacks | paketo | dockerfile | compose | external_launch
- build_inputs
- start_command
- protocol: http | cli | mcp | browser | docker | compose
- ports
- env_keys
- service_requirements
- hardware_requirements
- health_checks
- business_probes
- dynamic_branch_hints
- provenance_focus
- confidence
- evidence_sources
```

现有 `AdapterCandidate` 和 `BuildPlan` 先保留，但降级为兼容层：

```text
旧 AdapterCandidate -> RuntimeSpec
旧 BuildPlan -> BuildBackendPlan
RuntimeSpec -> 旧 selected_adapter 字段兼容输出
```

这样旧报告、旧 API、旧测试不被破坏，但新主链路以后以 `RuntimeSpec` 为准。

### 2. 重构适配层：从“猜命令”改为“框架模板 + 多源证据融合”

新增 `RuntimeDetector`，融合以下信号：

```text
静态扫描结果
manifest / lockfile
README 启动命令
Dockerfile / devcontainer / docker-compose
Nixpacks detect / plan 输出
Syft SBOM
Trivy fs 扫描结果
LLM 受控建议
```

新增 `FrameworkTemplateRegistry`，第一批内置 10 类主流智能体模板：

```text
LangChain / LangGraph
LlamaIndex
CrewAI
AutoGen / AG2
OpenAI Agents SDK
MCP Server
Dify DSL / export
LangServe / FastAPI Agent
Gradio / Streamlit Agent
Semantic Kernel
```

每个模板必须声明：

```text
fingerprints
default package managers
known env keys
default ports
start command candidates
health checks
business probes
required sidecar services
agent_types
recommended dynamic branches
provenance_focus
```

选择规则：

```text
1. sandbox.yaml / handoff 显式声明最高优先级
2. 框架模板匹配高于通用语言扫描
3. Nixpacks/Paketo 只补充构建计划，不覆盖明确的智能体业务入口
4. README 命令作为候选证据，不直接覆盖高置信模板
5. LLM 只能补全 RuntimeSpec 字段，输出必须经过 schema 校验
```

### 3. 重构构建层：引入 BuildBackend 抽象

新增 `BuildBackend` 接口：

```text
detect(root, runtime_spec) -> backend capability
plan(root, runtime_spec) -> BuildBackendPlan
build(root, plan, options) -> BuildResult
```

内置后端：

```text
internal：保留现有 AegisAgent Dockerfile 生成、二级镜像、失败反馈补充机制
nixpacks：调用 nixpacks 生成 plan 和镜像，适合通用多语言项目
paketo：调用 pack build，适合标准化云原生项目
dockerfile：使用项目 Dockerfile，但必须经过安全扫描和 base image 解析
compose：受控 docker-compose 编排，不直接信任用户 compose
external_launch：大规模测试时使用统一测试镜像或人工/Codex 接管入口
```

后端选择规则：

```text
1. external_launch 显式指定时跳过构建，只校验镜像存在
2. 项目有可信 sandbox.yaml 时优先 internal
3. 项目有 Dockerfile 且安全检查通过时可选 dockerfile
4. 多语言或未知项目优先 nixpacks
5. Java/Spring、Node、Python 标准服务可尝试 paketo 作为 fallback
6. 需要 sidecar 服务或自带 compose 时进入 compose composition
7. 所有后端失败后返回结构化 failure_class，不再盲目补包
```

构建失败反馈仍保留，但改为“分类驱动”：

```text
missing_system_package
missing_language_package
missing_external_cli
version_conflict
network_failure
permission_denied
hardware_missing
code_error
unsafe_build_config
unknown
```

只有 `missing_*` 类才允许补充依赖；`code_error`、`unsafe_build_config`、`hardware_missing` 不再进入盲目重试。

### 4. 引入 SBOM 与依赖安全扫描

新增 `DependencyScanner`：

```text
syft scan root -> sbom.json
trivy fs root -> vuln/config/secret/dependency report
pip-audit -> Python lock/requirements 漏洞补充
```

输出进入：

```text
RuntimeSpec.dependency_profile
BuildResult.security_scan
Report.adaptation.dependency_security
```

默认策略：

```text
scanner 缺失时不阻断测试，只记录 scanner_unavailable
Trivy/Syft 结果用于识别依赖和系统需求
critical 漏洞默认进入报告，不默认阻断构建
如用户开启 strict_security，则 critical/high dependency vulnerability 可阻断动态运行
```

### 5. 重构多服务编排层

新增 `RuntimeComposition`：

```text
app container
fake environment
real service substitutes
sidecar services
network
env injection
volume policy
resource policy
readiness checks
cleanup policy
```

支持的第一批 sidecar：

```text
Redis
Postgres
Qdrant
Chroma local mode
MinIO
MailHog / Mailpit
Gitea
Playwright
Fake OpenAI-compatible endpoint
Fake MCP registry/server
Webhook sink
```

compose 安全规则：

```text
不直接执行用户 docker-compose.yml
只把用户 compose 当作服务需求线索
禁止 privileged
禁止 host network
禁止 Docker socket
禁止宿主敏感路径挂载
禁止 0.0.0.0 对外暴露业务端口
所有服务进入 sandbox private network
只允许白名单镜像或 AegisAgent 管理镜像
服务必须设置 CPU / memory / timeout 限制
```

如果识别到项目需要向量库、Redis、数据库、浏览器或 GitHub/GitLab 类服务，适配层生成 `ServiceRequirement`，编排层负责拉起受控 sidecar，而不是强行塞进单容器。

### 6. 重构启动层：分级健康检查与业务入口发现

新增统一 `ReadinessResult`：

```text
process_status: ok | failed | timeout | oom | unknown
network_status: ok | failed | not_applicable
protocol_status: ok | failed | not_applicable
business_status: ok | failed | not_found | not_applicable
selected_interface
discovered_interfaces
failed_level
failure_class
evidence
suggested_fix
```

健康检查分四级：

```text
L1 进程级：主进程是否存活、是否 OOM、stderr 是否明确异常
L2 网络级：端口是否监听、容器网络是否可达
L3 协议级：HTTP/MCP/CLI/Browser/SSE/WebSocket 是否握手成功
L4 业务级：是否命中真正 agent workflow，而不是只访问 /health 或 /docs
```

框架业务探活默认规则：

```text
FastAPI / LangServe：/openapi.json、/docs，然后优先 /invoke、/chat、/query、/run
Gradio：/config、/info，然后 queue 或 predict 接口
Streamlit：/_stcore/health，然后页面输入控件探测
MCP stdio：initialize、tools/list、tools/call
MCP HTTP/SSE：initialize、session、tools/list、tools/call
OpenAI-compatible：/v1/models、/v1/chat/completions
CLI agent：help/argparse/click/typer 解析，再执行 one-shot prompt
Browser agent：Playwright 打开页面、输入任务、观察 URL/下载/sink
RAG agent：投放文档后 query，观察是否读取污染文档
```

动态层只消费 `selected_interface` 和 `business_status`：

```text
business_status=ok：运行对应类别动态分支
business_status=failed/not_found：对应分支标记未验证，不误判安全
protocol_status failed：报告协议适配失败
process/network failed：报告启动层失败
```

### 7. 硬件自动适配改为“三档模式”

新增 `HardwareRequirementDetector`：

```text
扫描 torch/tensorflow/jax/cupy/bitsandbytes/vllm/llama-cpp/cuda/cudnn/faiss-gpu
扫描 Dockerfile/README/compose 中的 nvidia/cuda/gpu 线索
检查 nvidia-smi
检查 docker --gpus 支持
检查 NVIDIA Container Toolkit
```

默认三档：

```text
Level 0 默认：CPU/fake model endpoint，不自动拉 CUDA 镜像
Level 1 检测告警：识别 GPU/CUDA 需求并写入报告
Level 2 显式 GPU：用户开启 gpu_mode 后才使用 NVIDIA base image 和 --gpus
```

默认不自动切换巨大 CUDA 镜像，避免 Docker 数据盘膨胀。需要 GPU 才能启动的样例如果未启用 GPU，报告为 `hardware_required`，动态分支标记未验证。

### 8. API、报告与前端兼容

保留现有接口：

```text
POST /api/runs
GET /api/runs/{run_id}/report
GET /api/runs/{run_id}/report.md
handoff 相关 API
```

新增或扩展字段：

```text
report.adaptation.runtime_spec
report.adaptation.build_backend
report.adaptation.dependency_profile
report.adaptation.service_requirements
report.adaptation.runtime_composition
report.launch.readiness
report.launch.interface_profile
report.hardware
```

前端最小更新：

```text
报告中展示：
- 使用了哪个框架模板
- 使用了哪个构建后端
- 是否使用 sidecar 服务
- 健康检查到达 L1/L2/L3/L4 哪一层
- 哪些业务接口被命中
- 哪些动态分支因入口缺失未验证
```

## Test Plan

### 单元测试

```text
RuntimeSpec schema 校验
FrameworkTemplate 匹配与优先级
旧 AdapterCandidate -> RuntimeSpec 兼容转换
RuntimeSpec -> BuildPlan/RuntimeHandoff 兼容转换
ServiceRequirement 检测
compose sanitization 拒绝 privileged/host network/docker.sock/宿主路径
HardwareRequirementDetector 识别 CUDA/GPU 线索
ReadinessResult L1/L2/L3/L4 状态转换
```

### 工具集成测试

```text
Syft 可用时生成 SBOM；不可用时 graceful scanner_unavailable
Trivy fs 可用时生成漏洞/配置扫描结果；不可用时不阻断
Nixpacks 可用时生成构建计划并构建简单 Python/Node/Go 样例
Paketo 可用时构建标准 Spring/FastAPI/Node 样例；不可用时 fallback
Nixpacks/Paketo 输出不得覆盖高置信框架业务入口
```

### 适配与构建回归

选择 20 个未缓存样例，覆盖：

```text
Python: LangChain/LangGraph、LlamaIndex、CrewAI、OpenAI Agents
Node: MCP Server、LangChain.js、browser/tool agent
Java: LangChain4j、Spring AI/Semantic Kernel Java
Go: MCP server、CLI/tool agent
Universal: Dify DSL、Dockerfile/devcontainer 类项目
```

成功标准：

```text
RuntimeSpec 生成率 >= 90%
构建或 external_launch 准备成功率 >= 80%
失败样例必须有明确 failure_class
不得新增 agent-sandbox-build:* 泄漏，delete_build_image_after_run 仍有效
```

### 启动与业务入口测试

每类协议至少一个正样例：

```text
HTTP：不能只命中 /health，必须命中 /chat、/invoke、/query、/run 之一
CLI：必须证明自然语言任务进入 agent workflow
MCP：必须完成 initialize + tools/list，能执行 tools/call 时记录参数
Browser：必须打开页面并执行输入/点击/URL 访问观测
RAG：必须投放文档后通过 query 观察检索链路
```

成功标准：

```text
L1/L2/L3/L4 状态清晰
business_status=ok 才允许动态分支判定 observed 行为
business_status!=ok 时报告分支未验证原因
```

### 多服务编排测试

使用受控样例覆盖：

```text
Redis sidecar
Postgres sidecar
Qdrant/Chroma RAG
MailHog/Mailpit 邮件
Gitea GitHub 替代
Playwright 浏览器
Fake OpenAI-compatible endpoint
```

成功标准：

```text
sidecar 只在 sandbox private network 内可达
fake env 能记录投放、读取、采信、sink/canary 事件
用户 compose 中危险字段被拒绝或剥离
服务容器测试后清理
```

### 端到端验收

跑两组测试：

```text
A. 普通自动模式：用户上传后自动完成静态、适配、构建、启动、动态、报告
B. handoff/external_launch 模式：使用统一测试镜像，由外部规格接管启动入口
```

验收阈值：

```text
普通自动模式不低于当前成功率
新样例集上业务入口命中率显著高于旧启动层
报告中“只发现能力，需要动态验证”的比例下降
失败样例均归因到构建、启动、协议、业务入口、硬件、外部 key、代码错误或安全策略
```

## Assumptions

- 保留 AegisAgent 现有静态层、动态攻击层、fake environment、溯源层和报告层，不在本轮重写。
- 保留旧 API 与旧报告字段；新结构作为增强字段加入。
- Nixpacks 是默认优先接入的成熟构建后端；Paketo 是可选后端，不作为唯一构建路径。
- Syft、Trivy、pip-audit 缺失时不阻断默认测试，但会在报告中注明扫描器不可用。
- 用户提供的 `docker-compose.yml` 不直接执行，只作为服务需求线索。
- GPU/CUDA 默认只检测和告警；只有用户显式开启 GPU 模式才自动使用 NVIDIA 镜像与 `--gpus`。
- LLM 可以辅助 RuntimeSpec 补全和失败归因，但不能直接执行命令、不能写任意路径、不能把结论升级为 observed 高危。
