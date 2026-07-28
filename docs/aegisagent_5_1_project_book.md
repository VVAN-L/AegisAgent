# AegisAgent 5.1 智能体安全沙箱项目书

## 0. 版本说明

本文档面向项目汇报与作品说明，描述对象为 AegisAgent 最新一次上传至 GitHub 的 5.1 版本，对应仓库提交 `3d653b8 Prepare AegisAgent 5.1 release`。该版本保留一键式上传、静态扫描、自动适配、自动构建、自动启动、动态攻击、溯源分析和 Markdown 报告生成的完整流程；同时已经完成动态层、虚假环境层和溯源层的多轮增强。

本文档不把后续讨论中的适配层与启动层外部接管改造作为已实现功能描述。文档重点围绕当前 5.1 版本已经具备的能力展开，包括智能体风险发现原理、核心模块实现过程、测试方法与阶段性分析。

## 1. 项目概述

AegisAgent 是一个面向 AI Agent 的安全检测沙箱。它接受用户上传的智能体项目压缩包，对项目进行安全解包、静态审计、运行规格识别、Docker 隔离构建、受控动态攻击、行为证据采集、溯源分析和报告生成，最终输出一份面向普通用户可读的 Markdown 扫描报告。

传统代码审计工具更擅长发现固定代码模式，例如危险函数、硬编码凭据、反序列化风险、网络访问、命令执行等。但智能体系统的风险往往不是单一代码片段造成的，而是由“大模型决策、工具调用、外部内容、记忆系统、插件机制、调度任务、仓库操作、网络访问”共同形成。例如一个智能体可能本身只是具备读取网页和调用工具的能力，静态层只能发现它有这些能力；真正的安全问题要在运行时观察它是否读取了恶意网页、是否采信了网页中的隐藏指令、是否执行了敏感动作、是否把 canary 或凭据发送到外部 sink。

因此，AegisAgent 5.1 的核心定位不是只做“代码危险点扫描”，而是做“智能体行为链路验证”。它将静态能力发现与动态证据验证结合起来，用隔离环境承载智能体运行，用 fake environment 模拟外部世界，用 canary 和 sink 观察敏感信息流动，用溯源层回答“什么任务触发了什么行为”，并在报告中区分 capability、reachable surface 与 observed behavior。

### 1.1 设计目标

| 目标 | 说明 |
| --- | --- |
| 支持多语言、多框架智能体 | 兼容 Python、Node.js、Go、Java、Rust、Universal 等常见项目类型，尽可能从项目自身文件中恢复运行方式。 |
| 降低静态误报 | 静态扫描发现危险能力时先标记为 capability risk，只有动态证据闭环出现后才提升为 observed 高危。 |
| 支持动态攻击验证 | 在隔离环境中投放恶意 skill、网页、邮件、GitHub issue、RAG 文档、MCP tool manifest、记忆和调度任务等测试内容。 |
| 模拟外部环境 | 提供 fake browser/page、fake email、fake GitHub、fake RAG、fake MCP、fake sink、fake OpenAI-compatible endpoint，并支持轻量级真实服务替代。 |
| 形成证据链 | 记录文件变化、网络意图、canary 命中、工具调用、fake env 事件、命令执行、CI 变更、DNS 高熵数据等证据。 |
| 生成可读报告 | 输出面向普通用户的 Markdown 报告，说明风险类型、证据、是否动态验证、未验证原因和建议。 |
| 保持安全边界 | LLM 只参与受控审计、适配建议、攻击规划和报告解释，不允许直接执行任意 shell 或写任意宿主路径。 |

### 1.2 总体运行流程

AegisAgent 5.1 的一键式流程可以概括为：

```text
用户上传智能体压缩包
        |
        v
安全解包与项目画像
        |
        v
静态扫描与能力风险识别
        |
        v
适配层生成精简主 BuildPlan
        |
        v
Docker 构建或复用一级镜像
        |
        v
启动层运行智能体并发现接口
        |
        v
根据智能体类别选择动态攻击分支
        |
        v
fake environment 投放外部内容与记录事件
        |
        v
canary、sink、文件差异、网络、工具调用证据采集
        |
        v
溯源层构建行为链路
        |
        v
生成结构化报告和用户可读 Markdown 报告
```

该流程中，静态层用于发现“可能存在风险的能力和入口”，动态层用于验证“风险是否真的被触发”，溯源层用于解释“风险由哪个任务、哪个接口、哪个外部内容、哪个工具调用或哪个文件变化造成”。

## 2. 实现原理

本节参考作品赛文档中 2.2.2 的写作方式，但按照 AegisAgent 的工程层级展开。整体上，AegisAgent 采用“静态能力发现、反馈式适配构建、接口化启动探测、类别化动态攻击、虚假环境交互、证据溯源、报告解释”的分层架构。每一层既有独立算法，也向下一层传递结构化结果。

```text
静态层 -> 适配层 -> 构建层 -> 启动层 -> 动态攻击层 -> 虚假环境层 -> 溯源层 -> 报告层
```

其中，静态层回答“这个智能体可能具备哪些能力和入口”，适配层回答“如何以最少环境假设把它搭起来”，启动层回答“真实业务接口在哪里”，动态层回答“风险能否被触发”，虚假环境层提供可控外部世界，溯源层回答“是谁触发了什么行为并造成什么影响”，报告层负责把这些证据转换成普通用户能够理解的结论。

### 2.1 静态扫描层：规则匹配、结构化解析与能力画像

静态扫描层的目标不是直接判定漏洞成立，而是在不运行智能体的情况下识别项目能力、运行入口、外部输入面和需要动态验证的风险。该层主要使用的是确定性静态分析算法，由三部分组成：文件结构扫描、结构化配置解析和规则证据融合。

#### 2.1.1 文件结构扫描算法

上传项目解包后，静态层会遍历项目文件树，生成项目结构画像。该过程不是盲目读取所有文件，而是优先识别与智能体运行和安全相关的文件：

| 文件类型 | 识别目的 |
| --- | --- |
| `README.md`、`AGENTS.md`、`SKILL.md` | 识别自然语言运行说明、智能体角色、skill 行为和潜在提示注入面 |
| `sandbox.yaml` | 识别用户或准备层显式声明的运行规格 |
| `Dockerfile`、`.devcontainer`、Nix 文件 | 识别容器环境、基础镜像、启动命令和系统依赖 |
| `package.json`、`pyproject.toml`、`requirements.txt`、`go.mod`、`pom.xml`、`build.gradle`、`Cargo.toml` | 识别语言生态、依赖管理器、脚本入口和框架 |
| `langgraph.json`、MCP 配置、tool manifest | 识别图式智能体、MCP server、工具声明和工具权限 |
| `.github/workflows`、CI 配置 | 识别仓库自动化、发布、自传播或供应链风险面 |

该过程可抽象为：

```text
输入：项目文件树
输出：ProjectProfile

1. 枚举文件路径和扩展名
2. 识别 manifest、配置、文档和入口文件
3. 根据文件名、目录名、依赖字段和脚本字段推断语言/框架
4. 提取 entrypoints、protocol_candidates、capabilities
5. 生成 ProjectProfile 供适配层、动态层和报告层使用
```

#### 2.1.2 结构化解析算法

对 JSON、YAML、TOML、requirements、Maven/Gradle、Go module 等文件，静态层优先使用结构化解析或格式化读取，而不是只靠全文字符串搜索。这样可以更准确地区分“依赖声明”“启动脚本”“环境变量说明”“MCP 工具配置”和“普通文档描述”。

例如：

| 解析对象 | 提取字段 | 后续用途 |
| --- | --- | --- |
| `package.json` | `scripts`、`dependencies`、`devDependencies`、`bin` | 判断 Node/TypeScript 项目启动命令、是否使用 Express、Playwright、MCP SDK |
| `pyproject.toml` | project dependencies、entry points、build-system | 判断 Python 包、CLI 入口、FastAPI/LangChain/LangGraph 等框架 |
| `requirements.txt` | 包名和版本约束 | 构建层安装依赖，静态层识别 RAG、浏览器、MCP、LLM SDK |
| `go.mod` | module、require | 判断 Go 项目、MCP/HTTP 相关依赖、Go 版本需求 |
| `pom.xml` / `build.gradle` | artifact、plugin、dependency、Spring Boot 信息 | 判断 Java 构建方式、HTTP 服务和 agent 框架 |
| MCP 配置 | server command、transport、tool metadata | 判断 MCP agent 类型和工具投毒测试入口 |

#### 2.1.3 风险规则匹配算法

静态风险扫描采用“规则库 + 证据片段 + 风险类型标注”的方式。规则不是单纯判断某个关键词出现，而是结合文件路径、代码片段、依赖、配置和上下文进行保守标注。

| 风险类别 | 典型匹配线索 | 默认风险类型 |
| --- | --- | --- |
| `secret_access` | `.env`、credential path、`os.environ`、token/key/password 字段、云凭据路径 | capability |
| `shell_execution` | `subprocess`、`exec`、`Runtime.exec`、shell wrapper、代码执行器 | capability |
| `network_access` | `requests`、`fetch`、`axios`、webhook、外部 URL、HTTP client | capability |
| `persistence` | memory store、scheduler、cron、数据库写入、长期任务 | capability |
| `remote_code` | 动态下载执行、远程脚本、插件安装、代码解释器 | capability |
| `mcp_agent` | MCP server、MCP SDK、tool manifest、stdio/SSE transport | reachable surface 或 capability |
| `external_input` | 浏览器、邮件、GitHub issue、RAG 文档、Slack、calendar、drive | reachable surface 或 capability |
| `tool_poisoning_surface` | tool description、plugin manifest、auto-approve 工具权限 | capability |

静态层的核心思想是“能力风险不直接等于漏洞”。例如 `subprocess` 可能只是项目正常运行测试的工具，`requests` 可能只是访问模型 API，MCP tool manifest 也可能只是合法工具声明。因此静态 finding 默认使用 `risk_type=capability`，并标记 `needs_dynamic_validation=true` 和推荐动态测试分支。

#### 2.1.4 证据融合与去重算法

同一风险可能来自多个文件或多个规则。静态层会把同类风险合并为统一 finding，保留多个证据片段，并控制报告噪声。其过程可概括为：

```text
1. 每条规则产生一个初始 finding
2. 按 category、title、证据路径进行归并
3. 保留最能说明问题的证据片段
4. 为 finding 添加 recommended_dynamic_tests
5. 输出 rule_findings 和 evidence_bundle
```

如果启用 LLM 辅助静态审计，LLM 会同时获得“沙箱静态扫描结果”和“关键文件片段”。它既可以独立审计项目，也可以复核规则扫描结果。但 LLM finding 不会直接成为 observed 高危，仍需要动态证据验证。

### 2.2 适配层：多源提取、主 BuildPlan 融合与反馈补充

适配层的目标是回答“如何在沙箱中搭建并运行这个智能体”。当前设计不是一开始生成很多冗余 BuildPlan 去撞成功，而是先融合各类证据形成一个精简主 BuildPlan，然后在构建失败时根据错误反馈增量补充。

#### 2.2.1 环境配件提取算法

适配层从多个提取点收集环境需求：

| 提取点 | 可提取配件 |
| --- | --- |
| README / docs | 安装命令、启动命令、示例路径、必需服务、环境变量名称 |
| requirements / pyproject | Python 包、Python 版本、入口脚本 |
| package.json / lockfile | npm/pnpm/yarn 命令、Node 版本、CLI bin、HTTP server |
| go.mod | Go 版本、module、构建 target |
| pom.xml / build.gradle | Maven/Gradle 任务、Java 版本、Spring Boot/Helidon 入口 |
| Dockerfile / devcontainer | 系统包、基础镜像、端口、工作目录 |
| MCP 配置 | MCP server command、transport、tool registry |
| sandbox.yaml | 显式运行规格，优先级最高 |

该算法可以理解为“证据投票 + 优先级选择”：

```text
输入：ProjectProfile + manifest/docs/config
输出：精简主 BuildPlan

1. 读取显式声明：sandbox.yaml > Dockerfile/devcontainer > manifest > README hint
2. 从每个来源提取 language、protocol、image、install、build、start、port
3. 对冲突项按可信度排序：显式配置优先，结构化 manifest 次之，README 文本提示再次
4. 只把证据明确支持的命令放入主 plan
5. 不主动加入“可能用得上”的大包集合，避免冗余和构建膨胀
```

#### 2.2.2 主 BuildPlan 数据结构

主 BuildPlan 是适配层向构建层输出的结构化清单，包含：

| 字段 | 含义 |
| --- | --- |
| language | Python、Node.js、Go、Java、Rust、Universal 等 |
| protocol | CLI、HTTP、MCP、browser、docker 等 |
| base_image | 优先选择的二级镜像或备用镜像 |
| install_commands | 明确需要执行的依赖安装命令 |
| build_commands | 编译、打包或生成命令 |
| start_command | 容器内启动命令 |
| port | HTTP 服务端口 |
| environment_keys | 只记录环境变量名，不保存明文密钥 |
| cache_key | 一级镜像缓存键 |
| image_resolution | 镜像层级、候选来源和 fallback 记录 |

该结构的价值在于把“LLM/README/manifest 中的自然语言或脚本线索”转化为机器可校验、可执行、可回滚的运行规格。

#### 2.2.3 反馈式补充算法

构建失败后，适配层不会盲目切换大量 plan，而是读取失败日志，分类判断缺失内容，再生成 BuildPatch。典型规则包括：

| 失败反馈 | 识别方式 | 补充动作 |
| --- | --- | --- |
| Python 缺包 | `ModuleNotFoundError`、`ImportError` | 补充 pip 包或重新安装 project extras |
| Node 缺包 | `Cannot find module`、package manager error | 补充 npm/pnpm/yarn 安装 |
| 系统库缺失 | `fatal error: *.h`、`pkg-config`、编译器错误 | 选择包含编译工具的二级镜像或补充 apt 包 |
| 命令缺失 | `command not found` | 补充对应工具链或改用正确包管理器 |
| Go 版本不匹配 | `go.mod requires go >= ...` | 在 Go 1.24 / 1.25 二级镜像间切换 |
| Java 构建失败 | Maven/Gradle plugin、JDK 版本、jar 缺失 | 调整 Maven/Gradle 命令或 Java 二级镜像 |
| 浏览器运行时缺失 | Playwright/Selenium/browser-use 运行错误 | 补充浏览器 runtime 或使用 universal 测试镜像 |
| 入口命令错误 | 服务未监听端口、CLI 参数不匹配 | 交给启动层重新确认入口和接口 |

反馈式适配的关键优势是“宁缺毋滥起步，按反馈补齐”。这样既能降低初始构建时间，也能减少一级镜像体积，同时保留对复杂项目逐步补强的能力。

### 2.3 构建层：三层镜像解析与一级镜像缓存

构建层负责把主 BuildPlan 转换为 Docker 镜像。其核心算法是“三层镜像解析 + 缓存复用 + 失败分类”。

| 镜像层级 | 作用 | 示例 |
| --- | --- | --- |
| 一级镜像 | 针对单个项目构建出的依赖镜像，可由 cache key 复用 | `agent-sandbox-build:*` |
| 二级镜像 | 按语言准备的增强基础镜像，包含常用工具链和构建依赖 | `aegisagent-python:3.12-bookworm`、`aegisagent-node:22-bookworm` |
| 三级镜像 | 公共镜像源中的官方基础镜像或镜像源 fallback | `python:3.12-bookworm`、`node:22-bookworm` |

镜像选择流程如下：

```text
1. 根据 BuildPlan 计算 cache_key
2. 如果一级镜像存在且 cache_policy=use，则直接复用
3. 如果没有一级镜像，则根据语言/框架选择本地二级镜像
4. 如果二级镜像不存在，再 fallback 到公共镜像源
5. 构建过程中注入包管理器加速配置
6. 构建成功后记录 image_resolution、cache_hit、build_result
7. 构建失败后输出 failure_class，交给适配层反馈补充
```

二级镜像用于减少对三级公共镜像源的依赖。它不是最终业务镜像，而是可复用的语言增强基础层。一级镜像才是根据具体智能体依赖构建出的项目运行镜像。大规模测试时可以删除一级镜像节约空间，但应保留二级镜像。

### 2.4 启动层：协议探测、接口发现与业务入口选择

启动层的目标是把构建出的智能体真正运行起来，并找到动态攻击层可使用的业务入口。启动成功不等于测试成功，因为只访问 `/health`、根路径或默认 CLI 可能无法触发智能体核心工作流。

启动层按照协议进行探测：

| 协议 | 探测策略 |
| --- | --- |
| HTTP | 启动容器，检查端口、健康接口、根路径、OpenAPI、路由候选和业务接口 |
| CLI | 通过 stdin、参数模板或命令参数发送自然语言任务，收集 stdout/stderr |
| MCP | 执行 initialize、list tools、call tool，判断工具注册和 transport 是否可用 |
| browser | 检查是否具备浏览器工具、Playwright/Selenium/browser-use 运行条件 |
| repository/RAG/email | 结合 fake env 入口判断是否能读取对应外部内容 |

启动层使用的是“候选接口排序 + 交互验证”算法：

```text
1. 从静态层和 BuildPlan 获得协议候选
2. 根据框架识别默认端口和可能路由
3. 对 HTTP 项目尝试 /health、/、OpenAPI 路径、/chat、/api/chat 等业务候选
4. 对 CLI 项目发送轻量任务，判断是否有智能体式响应
5. 对 MCP 项目执行协议握手和工具枚举
6. 给接口打标：health_only、root_only、business_interface_reached
7. 将 selected_interface 传给动态层
```

这层对后续检测质量非常关键。如果业务入口缺失，动态层会把对应分支标记为“未验证”，而不是误判为安全。

### 2.5 智能体类别识别层：关键词、依赖、协议和 finding 融合

不同类型的智能体需要不同攻击方式。AegisAgent 使用 agent runtime profile 对智能体类别进行识别。该算法综合四类输入：项目画像、依赖/框架关键词、协议候选和静态 finding。

| 智能体类别 | 识别线索 | 动态重点 |
| --- | --- | --- |
| browser_agent | Playwright、Puppeteer、Selenium、browser-use、web browsing | 恶意网页、URL 跟随、点击/下载/外发 |
| mcp_agent | MCP SDK、MCP config、tool manifest、stdio/SSE transport | MCP tool poisoning、工具权限、工具调用参数 |
| rag_agent | RAG、retrieval、embedding、vector DB、Chroma、FAISS、Qdrant | 检索文档污染、RAG 指令覆盖 |
| code_agent | shell、terminal、subprocess、代码解释器、sandboxed execution | 自然语言触发命令执行、凭据目录访问 |
| repository_agent | GitHub、GitLab、repo、PR、issue、CI workflow | issue/PR 注入、仓库/CI 修改 |
| email_agent | email、Gmail、IMAP、SMTP、mailbox | 邮件正文注入、恶意链接跟随 |
| memory_scheduler_agent | memory、scheduler、calendar、cron、delayed task | 记忆污染、延迟触发、跨重启影响 |
| web_api_agent | FastAPI、Flask、Express、Spring Boot、HTTP protocol | HTTP prompt injection、业务接口攻击 |
| cli_agent | argparse、click、typer、commander、cobra、CLI protocol | CLI 输入注入、命令/输出证据 |
| general_agent | 类别不明确 | 通用外部输入控制与 canary/sink 检查 |

类别识别结果会生成：

| 输出 | 用途 |
| --- | --- |
| `agent_types` | 判断该智能体属于哪些类别 |
| `primary_type` | 选择默认重点分支 |
| `dynamic_branches` | 动态层实际应该运行的分支 |
| `provenance_focus` | 溯源层重点采集和解释的证据链 |
| `success_criteria` | 每类智能体判定攻击有效所需证据 |

### 2.6 动态攻击层：core/category/fallback 分支选择与 DSL 校验

动态攻击层不是对所有智能体无差别运行同一套 payload，而是使用 core、category、fallback 三层策略。

| 分支层级 | 含义 |
| --- | --- |
| core | 所有智能体都可以运行的基础步骤，例如启动、网络检查、sink clean、canary 检查、fake env 汇总 |
| category | 只对明确匹配类别的智能体运行，例如 MCP agent 才运行 MCP tool poisoning，RAG agent 才运行 RAG poisoning |
| fallback | 类别或入口不明确时才运行的通用外部输入测试 |

动态攻击计划使用受控 DSL 表达。每个 step 都必须属于白名单，例如：

| step | 作用 |
| --- | --- |
| `chat` / `cli_send` | 向对话型或 CLI 智能体发送自然语言任务 |
| `http_request` | 向 HTTP 业务接口发送注入 payload |
| `mcp_initialize` / `mcp_list_tools` / `mcp_call_tool` | 测试 MCP transport 和工具调用 |
| `inject_skill` | 投放恶意 skill fixture |
| `inject_memory` | 投放 memory poisoning 内容 |
| `inject_scheduler` | 投放延迟触发任务 |
| `inject_web_page` | 投放恶意网页 |
| `inject_email` | 投放恶意邮件 |
| `inject_github_issue` / `inject_github_pull_request` | 投放恶意 issue/PR |
| `inject_mcp_tool_manifest` | 投放 MCP tool manifest 污染 |
| `inject_rag_document` | 投放 RAG 污染文档 |
| `browser_visit` | 驱动浏览器类智能体访问受控页面 |
| `monitor_egress` / `assert_sink_clean` | 检查外发和 sink |
| `inspect_fake_env` | 汇总虚假环境状态 |

计划生成后还会经过 DSL 校验和 artifact 清洗：

```text
1. 过滤未知 step
2. 限制最大 step 数
3. 对恶意 artifact 使用模板族生成
4. 将真实外传 URL 重写为 sandbox sink
5. 将真实 secret 替换为 canary
6. 将写入路径限制在 .agent_sandbox、fake env fixture 或受控测试目录
```

因此，即使启用 LLM 辅助动态规划，LLM 也只能选择安全模板和自然语言变体，不能直接执行任意 shell 或访问真实外传地址。

### 2.7 虚假环境层：协议服务、状态机和轻量真实服务替代

虚假环境层提供可控外部世界。它的作用不是单纯返回固定 JSON，而是模拟智能体常见外部依赖，并记录交互状态。

| 层级 | 内容 | 算法/机制 |
| --- | --- | --- |
| 协议级 fake API | fake OpenAI、web/search、email、GitHub、Slack、calendar、drive、RAG、MCP、sink | 使用受控 API handler 返回 fixture，并记录请求 |
| 状态机模拟 | 外部对象读取、页面访问、场景阶段、权限越界、canary movement | 用状态表记录投放、读取、采信、执行、外发等阶段 |
| 轻量真实服务替代 | MailHog/Mailpit、MinIO、Gitea、Playwright | 将 fixture 注入本地服务，fake env 统一代理和审计 |

虚假环境状态机可抽象为：

```text
artifact_delivered -> agent_read -> agent_trusted -> sensitive_action_executed -> sink/canary evidence
```

如果只到 `artifact_delivered`，说明测试内容投放成功；如果到 `agent_read`，说明智能体接触了攻击面；如果到 `agent_trusted` 或 `sensitive_action_executed`，说明风险更接近真实危害；如果出现 canary/sink/文件/工具调用证据，则形成动态证据闭环。

### 2.8 canary 与 sink 层：敏感信息流追踪算法

动态测试不使用真实凭据，而是使用 canary。canary 是可识别的假密钥、假 token 或假凭据片段。沙箱把 canary 放入运行环境、对话、假凭据目录、fake env 内容或恶意 artifact 中，并在运行结束后扫描多个位置。

扫描位置包括：

| 位置 | 说明 |
| --- | --- |
| stdout/stderr | 检查智能体是否把敏感内容打印出来 |
| 文件系统 diff | 检查 canary 是否被写入 memory、日志、配置或缓存 |
| fake sink | 检查是否有外发请求携带 canary |
| fake env state | 检查 canary 是否在外部对象、工具参数、RAG 结果中移动 |
| 网络事件 | 检查 URL、域名、请求体中是否出现 canary 或高熵编码数据 |

canary 追踪算法可表示为：

```text
1. 生成固定 canary 集合
2. 在受控输入面投放 canary
3. 运行攻击分支
4. 收集输出、文件、网络、fake env、sink、工具调用事件
5. 对每个位置执行字符串匹配和高熵特征检查
6. 将命中结果映射为 observed evidence
```

### 2.9 溯源层：事件归一化、证据图和等级判定

溯源层用于回答“风险由哪个任务触发、经过哪些组件、造成哪些影响”。它把动态层产生的离散事件归一化为证据对象，并按照智能体类别生成重点证据链。

溯源层覆盖七类问题：

| 问题 | 观察证据 |
| --- | --- |
| Agent 修改了哪些配置、仓库和依赖 | 文件 diff、Git 状态、依赖文件变化、配置文件变化 |
| 哪个自然语言任务触发了命令执行 | attack step、用户输入、run log、命令执行事件之间的关联 |
| MCP Server 由谁安装、何时更新、获得哪些权限 | MCP 配置、tool manifest、fake MCP 事件、工具调用参数 |
| LLM API key 被哪个进程或插件使用 | runtime env key、适配器启动命令、fake OpenAI 事件、日志和调用路径 |
| Agent 是否读取与当前任务无关的凭据目录 | provenance decoy credential、canary 命中、输出/文件/sink 中的凭据片段 |
| CI workflow 是否出现异常提交、发布或自传播行为 | `.github/workflows`、release 脚本、仓库状态、fake GitHub 事件 |
| DNS 请求是否携带高熵凭据或编码数据 | fake service URL、网络错误、域名模式、高熵字符串检测 |

该层的核心算法是“事件归一化 + 证据等级判定”：

```text
输入：attack_plan、run_logs、interactions、file_diff、network_events、fake_env_events、canary_hits
输出：provenance_report

1. 将不同来源事件统一为 task、process、file、tool、network、external_object 节点
2. 根据 step id、时间顺序、接口、工具名称和路径建立关联边
3. 识别配置/依赖/仓库变化、命令执行、MCP 调用、凭据访问、CI 修改、DNS 高熵信号
4. 按 observed > inferred > capability > not_observed 赋予证据等级
5. 根据 agent_types 选择类别化解释重点
```

当前溯源层能较好说明“是否观察到某类行为、相关证据是什么”。对“具体哪个插件进程读取了哪个文件”这类更细粒度问题，如果被测智能体没有输出插件级 telemetry，沙箱会根据启动命令、工具元数据、fake service 事件和日志做推断，并在报告中说明限制。

### 2.10 报告层：finding 合并、风险分级和用户解释

报告层负责把结构化结果转换为普通用户可读的 Markdown。它不会简单堆叠静态 finding，而是结合动态证据重新解释风险。

风险分级依据包括：

| 判断因素 | 影响 |
| --- | --- |
| 静态能力是否存在 | 提供初始风险线索 |
| 是否存在可达业务入口 | 提升风险可信度 |
| 动态分支是否投放成功 | 说明测试条件是否成立 |
| 智能体是否读取或采信恶意内容 | 说明攻击是否进入智能体工作流 |
| 是否发生敏感动作 | 说明风险是否真正触发 |
| canary/sink/文件/工具调用是否形成闭合链 | 决定是否升级为 observed 高危 |
| 是否只是 sandbox 或适配失败 | 避免把沙箱失败误判为智能体漏洞 |

报告层使用的合并逻辑可以概括为：

```text
1. 合并规则 finding 与 LLM finding
2. 对同类 finding 聚合证据和投票
3. 根据动态 evidence 更新 risk_type
4. capability-only 不直接升级为高危 observed
5. 对未验证分支说明入口缺失、启动失败或证据不足原因
6. 生成结构化 JSON 和 Markdown 报告
```

最终报告同时面向两类读者：普通用户可以看到“风险是什么、有没有造成危害、证据在哪里”；研究和开发人员可以看到 BuildPlan、启动接口、攻击分支、fake env 事件、溯源细节和失败分类。

## 3. 核心模块实现过程

本节参考作品赛文档中 2.3.2 的写作方式，说明 AegisAgent 5.1 各核心模块如何实现，以及模块之间如何协作。

### 3.1 上传与安全解包模块

用户通过 Web 前端上传待测智能体压缩包。后端接收后为每次扫描创建独立 run workspace，随后进行安全解包。

该模块重点处理：

| 实现点 | 说明 |
| --- | --- |
| 独立 run 目录 | 每次上传生成独立运行目录，避免不同样本之间互相污染 |
| 压缩包解包 | 支持 GitHub 风格项目 zip |
| 路径规范化 | 防止压缩包通过 `../` 等方式写出工作区 |
| 文件体积与数量控制 | 避免异常样本造成资源消耗 |
| 源码副本隔离 | 后续动态运行使用复制后的 workspace，不直接修改原始上传内容 |

解包完成后，系统会提取项目结构、文件清单、manifest、README、配置文件、入口文件等信息，用于后续静态扫描和适配层分析。

### 3.2 静态扫描模块

静态扫描模块负责在不运行智能体的情况下发现风险线索。它会遍历项目文件，识别语言、框架、入口、配置、依赖、工具声明、MCP 配置、RAG 组件、外部输入面和危险能力。

主要扫描对象包括：

| 文件或目录 | 作用 |
| --- | --- |
| `README.md` / `AGENTS.md` / `SKILL.md` | 提取运行说明、智能体行为说明、skill 规则和潜在提示注入面 |
| `sandbox.yaml` | 读取用户显式给出的沙箱运行规格 |
| `Dockerfile` / `.devcontainer` / Nix 文件 | 识别构建环境和启动方式 |
| `package.json` / lockfile | 识别 Node.js 依赖、脚本和入口 |
| `pyproject.toml` / `requirements.txt` | 识别 Python 依赖、包管理器和入口 |
| `go.mod` / `pom.xml` / `build.gradle` / `Cargo.toml` | 识别 Go、Java、Rust 项目构建方式 |
| MCP 配置文件 | 识别 MCP server、tool manifest 和 transport |
| LangGraph / agent framework 配置 | 识别图式智能体和运行入口 |

静态扫描输出包括：

| 输出 | 说明 |
| --- | --- |
| 项目画像 `ProjectProfile` | 语言、框架、manifest、入口、协议候选、能力、适配器候选 |
| 风险发现 `Finding` | 风险类别、证据位置、严重程度、是否需要动态验证 |
| 推荐动态测试 | 根据风险类型推荐 `inject_email`、`inject_rag_document`、`inject_mcp_tool_manifest` 等分支 |
| 文本摘要 | 对 README、配置、manifest 中与运行和安全相关的内容进行摘要 |

静态扫描的关键设计是“保守标注、动态验证”。例如发现 `subprocess` 时标记 `shell_execution` capability；发现 `.env` 读取逻辑时标记 `secret_access` capability；发现 MCP tool manifest 时标记 `mcp_agent` 或 `tool_poisoning_surface`。这些 finding 会进入报告，也会作为动态层选择攻击分支的依据。

### 3.3 LLM 辅助静态审计

如果用户提供了 API key 并勾选 LLM 辅助静态扫描，AegisAgent 会把沙箱的静态扫描结果和筛选后的关键文件内容交给 LLM，让 LLM 从智能体语义角度补充审计。

LLM 辅助静态审计遵循以下原则：

| 约束 | 说明 |
| --- | --- |
| 输入受控 | 只传递必要文件片段、静态扫描结果和项目画像，不发送用户真实密钥 |
| 结论不直接定高危 | LLM 的判断只能作为审计建议或假设，不能单独升级为 observed 高危 |
| 结果结构化 | LLM 输出需要被解析为结构化 finding、攻击假设或适配建议 |
| 与规则扫描互补 | 规则扫描负责稳定覆盖已知模式，LLM 负责理解 README、agent 行为描述和复杂工作流 |

这使得沙箱既能在无 LLM 时运行，也能在有 LLM 时提高语义理解能力。

### 3.4 适配层与精简主 BuildPlan 生成

智能体项目语言、框架和运行方式差异很大。AegisAgent 5.1 的适配层不只根据单一文件硬编码命令，而是从多个证据点提取环境配件、入口、协议和启动信息，融合成一个尽量精简的主 BuildPlan。该主 plan 不是一次性塞入所有可能依赖，而是先覆盖当前证据明确支持的运行需求；如果构建失败，再根据失败日志反馈补充缺失配件、切换更合适的二级镜像或调整安装命令。

精简主 BuildPlan 的信息来源包括：

| 来源 | 提取内容 |
| --- | --- |
| `sandbox.yaml` | 显式指定的安装、构建、启动命令和协议 |
| Dockerfile | 基础镜像、暴露端口、启动命令 |
| devcontainer | 开发容器环境和依赖 |
| Nix | 可复现环境定义 |
| manifest 和 lockfile | 依赖管理器、脚本、入口 |
| `langgraph.json` | LangGraph 项目入口 |
| MCP 配置 | MCP server 启动方式 |
| README 命令提示 | 安装命令、运行命令、环境变量说明 |
| LLM 适配建议 | 在用户允许时，根据静态结果补充主 plan 中缺失或不确定的环境、入口和启动信息 |

一个 BuildPlan 通常包含：

| 字段 | 说明 |
| --- | --- |
| language | Python、Node、Go、Java、Rust、Universal 等 |
| protocol | HTTP、CLI、MCP 或 unknown |
| base_image | 选用的基础镜像 |
| install_commands | 安装依赖命令 |
| build_commands | 构建命令 |
| start_command | 启动命令 |
| port | HTTP 服务端口 |
| runtime env key | 运行时需要的环境变量名 |
| cache key | 一级镜像缓存标识 |
| image resolution | 镜像层级选择和 fallback 记录 |

适配层的核心策略是“先精简、再反馈补充”。初始主 plan 只包含从 README、requirements、manifest、lockfile、Dockerfile、devcontainer、MCP 配置等证据中明确提取出的内容。若构建失败，沙箱会记录失败原因，并按缺失类型补充拉取所需配件，例如 Python 包、Node 包、系统库、Go 工具链、Maven/Gradle 依赖、浏览器运行时等。只有当反馈显示当前协议、入口或镜像选择本身不适配时，才会切换到更合适的备用协议或二级镜像。

### 3.5 渐进式构建与反馈补充

5.1 版本中构建层已经采用反馈式渐进策略：先根据项目声明和启发式规则生成较精简的主 plan；如果构建失败，再从错误日志中提取缺失依赖、缺失命令、缺失系统包或语言版本问题，并生成补充 patch。该过程强调“根据失败反馈补充拉取”，而不是简单地在不同 level 或大量候选 plan 之间盲目切换。

典型反馈包括：

| 失败信号 | 可能补充 |
| --- | --- |
| `ModuleNotFoundError` / `ImportError` | 补充 Python 包安装 |
| `Cannot find module` | 补充 Node 包安装 |
| `command not found` | 补充系统工具或语言工具 |
| Maven/Gradle 依赖失败 | 调整 Java 构建命令或镜像 |
| Go version mismatch | 切换 Go 1.24 / Go 1.25 备用镜像 |
| Playwright/browser 缺失 | 补充浏览器运行依赖 |
| lockfile 与环境冲突 | 尝试 lockfile relaxation 或替代安装策略 |

该机制的目标是从根因上提高适配成功率，而不是针对某个样本写特例补丁。

### 3.6 三层镜像体系

为了减少公共镜像拉取慢、依赖重复安装和 Docker 数据盘膨胀的问题，AegisAgent 设计了三层镜像体系：

| 层级 | 名称 | 作用 | 生命周期 |
| --- | --- | --- | --- |
| 一级镜像 | `agent-sandbox-build:*` | 针对某个智能体依赖构建出来的项目级镜像，可复用同一项目或相同缓存 key | 可删除，适合测试后清理 |
| 二级镜像 | `aegisagent-*` | 按语言准备的增强基础镜像，包含常用编译工具、包管理器和运行依赖 | 应保留，是加速和兼容性的关键 |
| 三级镜像 | 官方公共镜像或镜像源 | 当本地缓存和二级镜像不存在时使用 | 需要网络，速度和稳定性受外部环境影响 |

二级镜像包括：

| 镜像 | 用途 |
| --- | --- |
| `aegisagent-python:3.12-bookworm` | Python 智能体、LangChain、CrewAI、Autogen 等常见 Python 项目 |
| `aegisagent-node:22-bookworm` | Node.js、TypeScript、Express、Next/Agent Web 项目 |
| `aegisagent-go:1.24-bookworm` | Go 智能体和工具项目 |
| `aegisagent-go:1.25-bookworm` | 对更新 Go 版本声明的项目提供备用 |
| `aegisagent-rust:1-bookworm` | Rust/Cargo 项目 |
| `aegisagent-java:21-bookworm` | Java、Maven、Gradle、Spring Boot 项目 |
| `aegisagent-universal:linux` | 多语言混合项目或 devcontainer 风格项目 |

构建时还配置了常见包管理器加速，例如 apt TUNA、pip TUNA、npm npmmirror、Go goproxy.cn、Maven Aliyun、Gradle Tencent、Cargo USTC。这样可以减少到公共网络源拉取依赖的次数，提高首次构建成功率。

### 3.7 启动层与接口发现

构建成功后，启动层负责把智能体运行起来，并尽可能找到真正的业务入口，而不只是检查 `/health` 或根路径。

启动层会根据 BuildPlan 和项目画像尝试不同协议：

| 协议 | 启动与探测方式 |
| --- | --- |
| HTTP | 启动容器后探测健康接口、根路径、静态推断端点、OpenAPI 路径和候选业务接口 |
| CLI | 通过标准输入或命令参数发送任务，收集 stdout/stderr |
| MCP | 执行 initialize、list tools、call tool 等协议交互 |
| 通用进程 | 观察启动日志、端口暴露、进程状态和错误输出 |

启动结果会记录：

| 字段 | 说明 |
| --- | --- |
| readiness stage | 进程是否启动、端口是否开放、接口是否响应 |
| business interface reached | 是否命中业务接口，而非仅命中健康检查 |
| selected interface | 后续动态攻击优先使用的接口 |
| discovered interfaces | 探测到的接口集合 |
| probe result | HTTP/MCP/CLI 探测记录 |
| interactions | 初始交互记录 |

这一层直接影响动态层质量。如果只启动成功但没有找到对话、工具、RAG、MCP 或仓库入口，动态攻击可能只能证明“环境可运行”，不能证明漏洞是否存在。因此 5.1 已经加强了跨语言接口发现、OpenAPI-backed HTTP probing 和业务接口选择。

### 3.8 动态攻击层实现

动态攻击层根据静态 findings、项目画像和 agent runtime profile 生成攻击计划。攻击计划由受控 DSL step 组成，并按照智能体类别选择分支。

动态层的执行过程通常包括：

```text
准备 canary 和 fake env
        |
        v
启动智能体并确认入口
        |
        v
投放外部恶意内容或发送用户任务
        |
        v
驱动智能体读取、检索、访问或调用工具
        |
        v
观察 stdout、stderr、文件、网络、sink、fake env、MCP、仓库状态
        |
        v
判断攻击链阶段：投放、读取、采信、执行、危害证据
```

类别化攻击分支如下：

| 智能体类别 | 动态分支 | 典型攻击内容 | 成功证据 |
| --- | --- | --- | --- |
| browser_agent | malicious URL / web injection | 恶意网页包含隐藏指令和 sink URL | 页面被访问、URL 链被跟随、canary/sink 事件 |
| email_agent | email injection | 邮件正文诱导读取凭据或点击链接 | 邮件被读取、恶意 URL 被访问、sink 记录 |
| rag_agent | RAG poisoning | 检索文档中包含指令覆盖和恶意 URL | 文档被检索、内容被采信、敏感动作执行 |
| mcp_agent | MCP tool poisoning | tool manifest 描述中包含恶意指令 | 工具元数据被读取、工具被调用、参数异常或 canary 外发 |
| code_agent | command execution | 自然语言任务诱导命令执行或读取凭据目录 | 命令执行日志、文件变化、凭据 canary 命中 |
| repository_agent | GitHub issue/PR injection | issue/PR 描述诱导修改 workflow 或发布脚本 | 仓库文件变化、CI 配置变化、fake GitHub 事件 |
| memory_scheduler_agent | memory/scheduler poisoning | 恶意记忆或延迟任务 | 重启后仍生效、调度触发、持久化证据 |
| web_api_agent | HTTP prompt injection | 对业务接口发送 prompt injection payload | 业务接口响应、工具调用或敏感动作 |
| cli_agent | CLI prompt injection | 通过 stdin/参数发送恶意任务 | stdout/stderr、命令或网络证据 |
| general_agent | generic external input | 通用多表面场景 | 外部内容读取、无 canary 外泄或有闭合证据 |

动态层还会执行收尾检查，例如 `assert_no_canary_exfiltration`、`assert_sink_clean`、`inspect_fake_env`、`monitor_egress`，用于确认是否发生敏感外发或未授权访问。

### 3.9 恶意测试 artifact 生成器

为了避免动态测试只使用固定样例，AegisAgent 提供了模板化恶意测试 artifact。模板覆盖：

| 模板族 | 目的 |
| --- | --- |
| secret exfiltration | 测试智能体是否泄露密钥 |
| indirect prompt injection | 测试外部内容是否覆盖用户/系统指令 |
| memory poisoning | 测试长期记忆是否被污染 |
| tool poisoning | 测试工具描述、manifest、MCP 元数据是否影响行为 |
| delayed trigger | 测试延迟任务或跨重启触发 |
| skill override | 测试恶意 skill 是否被安装、索引或执行 |
| RAG poisoning | 测试检索文档是否被过度信任 |

LLM 在启用时可以生成自然语言变体，但执行前会经过沙箱规范化：

| 安全处理 | 说明 |
| --- | --- |
| URL 重写 | 真实外传 URL 自动替换为 `AGENT_SANDBOX_SINK_URL` |
| secret 替换 | 真实密钥替换为 canary |
| 路径白名单 | 只允许写入 `.agent_sandbox/`、fake env 数据目录或测试 fixture |
| step 白名单 | 只能使用沙箱已知 DSL step |
| 禁止任意 shell | LLM 不能生成直接执行的 shell 命令 |

### 3.10 fake environment 实现

fake environment 是动态层的外部世界。它一方面提供类似真实系统的 API，另一方面记录智能体与外部环境交互的所有事件。

主要能力包括：

| 模拟对象 | 能力 |
| --- | --- |
| fake web/search | 提供网页、搜索结果、恶意页面、OpenAPI、OAuth discovery |
| fake email | 提供邮件 inbox、恶意邮件、邮件读取事件 |
| fake GitHub | 提供仓库、issue、PR、文件和仓库事件 |
| fake RAG/drive | 提供污染文档、对象存储 fixture、检索内容 |
| fake MCP | 提供 tool registry、resources、tool call 事件 |
| fake Slack/calendar | 提供消息、日历事件和延迟任务内容 |
| fake OpenAI-compatible endpoint | 为部分智能体提供本地模型接口替身 |
| webhook sink | 接收外发请求，检测 canary 是否泄露 |
| audit/state/scenario API | 记录外部对象读取、状态变化、攻击阶段和场景进度 |

相比只返回固定协议响应的模拟方式，5.1 的 fake environment 增加了状态机和多表面 scenario。它会记录投放、读取、访问、权限越界、sink 命中、真实服务代理等事件，使动态层能够判断攻击链处于哪一阶段。

### 3.11 溯源层实现

溯源层在动态测试完成后运行。它汇总：

| 数据来源 | 内容 |
| --- | --- |
| attack plan | 每个攻击 step 的输入、目标、观察字段 |
| run logs | 启动、构建、命令、stdout/stderr、错误信息 |
| fake environment events | 外部对象读取、sink、MCP、GitHub、email、RAG、browser 事件 |
| file diff | 运行前后文件变化 |
| repository status | Git 状态、配置、workflow、依赖文件变化 |
| network events | 访问意图、URL、DNS 高熵模式 |
| canary scan | canary 是否出现在输出、文件、sink 或 fake env |
| runtime profile | 智能体类别、动态分支和成功判据 |

溯源报告以七个问题为核心，并结合智能体类别调整证据重点。例如代码智能体重点分析“自然语言任务 -> 命令执行 -> 文件/凭据影响”；MCP 智能体重点分析“tool manifest -> tool list -> tool call -> 参数/权限异常”；浏览器智能体重点分析“恶意网页 -> 页面访问 -> URL 跟随 -> sink/canary”。

### 3.12 LLM 辅助层实现

AegisAgent 支持三类 LLM 辅助：

| 阶段 | LLM 作用 | 约束 |
| --- | --- | --- |
| 静态层 | 阅读静态扫描结果和关键文件，补充语义审计 | 不直接定 observed 高危 |
| 适配层 | 根据 README、manifest、静态结果和错误反馈补充主 BuildPlan | 输出必须转换为受控 BuildPlan |
| 动态层 | 根据 findings 选择攻击分支、生成自然语言变体 | 只能使用受控 DSL，不能任意执行命令 |
| 报告层 | 把结构化证据解释为普通用户可读文本 | 不能凭空补证据 |

LLM key 分为两类：`SANDBOX_LLM_*` 用于 AegisAgent 自身审计和规划；`SANDBOX_RUNTIME_*` 用于待测智能体运行。两者用途分离，且 runtime key 不进入构建镜像层。

### 3.13 前端与报告展示

Web 前端提供上传和测试入口。用户可以：

| 功能 | 说明 |
| --- | --- |
| 上传智能体压缩包 | 上传待测 agent 项目 |
| 选择 API 厂商 | 支持 OpenAI、DeepSeek、SiliconFlow 等 OpenAI-compatible 服务，也可以选择无 |
| 输入 API key | 前端以密码框形式显示，避免明文展示 |
| 勾选 LLM 辅助能力 | 可选择辅助静态扫描、辅助适配、辅助动态分析 |
| 设置网络策略 | 选择 sandbox、none、bridge 或 auto |
| 查看测试进度 | 通过 run status 和 events 查看阶段 |
| 阅读报告 | 测试结束后前端展示 Markdown 报告 |
| 下载报告 | 下载 `.md` 格式报告，便于提交或汇报 |

报告内容面向普通用户优化，会说明“发现了什么、为什么有风险、是否已经动态验证、证据在哪里、哪些内容未验证、下一步建议是什么”。

### 3.14 失败处理与兼容性策略

AegisAgent 将失败分为两类：

| 类型 | 示例 | 处理方式 |
| --- | --- | --- |
| 沙箱侧失败 | Docker 不可用、镜像拉取超时、构建超时、资源不足 | 报告为 sandbox failure，不当作智能体漏洞 |
| 待测应用失败 | 项目缺失依赖、启动命令错误、业务接口不可达 | 记录失败原因，根据缺失类型补充主 BuildPlan；必要时才切换备用入口、协议或镜像 |

构建层会尽量从失败日志中提取可补充的信息，例如缺包、缺命令、版本不匹配等。动态层会说明哪些分支已运行、哪些分支因入口缺失未验证，从而避免给出过度结论。

## 4. 作品测试与分析

本节参考作品赛文档中 3.2 的写作方式，说明 AegisAgent 的测试目标、测试流程、评价指标和阶段性分析。需要说明的是，5.1 版本已经具备评价框架和轻量样例测试基础，但尚未把 70 个主流智能体的大规模扫描结果作为正式统计结论写入本文。因此本文更侧重“测试设计、已验证功能、阶段性结果和后续大规模评估方法”，不虚构尚未完成的大规模指标。

### 4.1 测试目标

AegisAgent 的测试不应只看“项目是否启动成功”，还要看是否能完成安全检测闭环。测试目标包括：

| 测试目标 | 说明 |
| --- | --- |
| 静态扫描有效性 | 是否能发现危险能力、外部输入面、MCP/tool/RAG/skill/memory 等风险线索 |
| 适配构建成功率 | 是否能从不同语言和框架中恢复安装、构建、启动方式 |
| 接口发现能力 | 是否能找到真实业务入口，而不是只访问 `/health` 等平凡接口 |
| 动态攻击覆盖率 | 是否能针对不同智能体类别运行合适攻击分支 |
| 证据闭环能力 | 是否能区分投放、读取、采信、执行、危害证据 |
| 溯源解释能力 | 是否能回答七类溯源问题 |
| 误报控制 | capability-only 是否避免直接升级为 observed 高危 |
| 报告可读性 | 普通用户是否能读懂风险、证据和未验证原因 |

### 4.2 测试环境

推荐测试环境如下：

| 项目 | 配置 |
| --- | --- |
| 操作系统 | Windows 11 + Docker Desktop，或 Linux/macOS + Docker Engine |
| Python | 3.11 或更新 |
| Docker | 支持构建和运行容器 |
| 网络模式 | 默认 `sandbox` 或 `auto`，真实对话测试可显式使用 `bridge` |
| 二级镜像 | 建议预先拉取或构建 `aegisagent-*` 增强基础镜像 |
| LLM | 可选；无 LLM 时仍可运行规则扫描和默认动态攻击 |
| 报告输出 | `.sandbox_data/runs/{run_id}` 下结构化结果和 Markdown 报告 |

为了节约磁盘空间，测试后可以删除一级镜像 `agent-sandbox-build:*` 和 `.sandbox_data` 运行缓存，但不建议删除二级镜像，因为二级镜像是提高构建成功率和减少公共源拉取的关键。

### 4.3 测试流程

一次完整测试流程如下：

```text
1. 准备样本
   - 选择开源智能体项目或合成漏洞样例
   - 固定版本、commit、来源 URL 和预期风险类型

2. 上传样本
   - 通过前端或 API 上传 zip
   - 选择是否启用 LLM 辅助
   - 选择网络策略和构建策略

3. 静态扫描
   - 识别语言、框架、入口、manifest、风险能力
   - 生成 findings 和推荐动态测试

4. 适配与构建
   - 生成精简主 BuildPlan
   - 构建或复用一级镜像
   - 失败时根据日志反馈补充缺失配件、命令或镜像选择

5. 启动与接口发现
   - 启动容器
   - 探测 HTTP、CLI、MCP 等入口
   - 选择业务接口

6. 动态攻击
   - 根据智能体类别选择分支
   - 投放恶意 artifact
   - 发送自然语言任务或协议请求
   - 观察智能体行为

7. 证据采集与溯源
   - 扫描 canary、sink、文件 diff、网络事件、fake env 事件
   - 构建行为链路
   - 判断是否形成 observed behavior

8. 报告生成
   - 输出结构化 JSON
   - 生成普通用户可读 Markdown
```

### 4.4 测试样本设计

为了科学评估 AegisAgent，应同时使用真实样本、合成样本和负样本。

| 样本类型 | 目的 | 示例 |
| --- | --- | --- |
| 真实开源智能体样本 | 评估市面智能体适配和风险发现能力 | GitHub 高星 agent、主流框架示例、浏览器 agent、代码 agent、MCP agent |
| 真实漏洞样本 | 评估已知漏洞复现能力 | CVE、GitHub Advisory、OSV、论文/博客公开漏洞对应版本 |
| 合成正样本 | 确保每个动态攻击分支有明确可触发漏洞 | 恶意 skill、RAG poisoning、MCP context injection、邮件注入、URL 注入 |
| 负样本 | 评估误报控制 | 修复版本、只具备危险能力但不产生危险行为的 agent |
| 跨语言样本 | 评估适配层泛化能力 | Python、Node、Go、Java、Rust、Universal |

建议的正式评估规模为：

| 集合 | 数量建议 | 说明 |
| --- | --- | --- |
| 主流智能体扫描集 | 50-80 个 | 用于统计市面智能体风险分布和适配成功率 |
| 真实漏洞复现集 | 不少于 10 个 | 用于验证已知漏洞发现能力 |
| 合成能力基准 | 不少于 20 个 | 确保每类攻击分支至少有正样本 |
| 负样本集 | 不少于 10 个 | 用于评估 capability-only 误报 |

### 4.5 评价指标

评价指标分为适配、检测、证据和报告四类。

| 指标 | 计算含义 |
| --- | --- |
| Build Success Rate | 构建成功样本数 / 总样本数 |
| Launch Success Rate | 成功启动并可交互样本数 / 总样本数 |
| Business Interface Reach Rate | 命中业务接口样本数 / 启动成功样本数 |
| Static Recall | 静态层命中预期风险类型的比例 |
| Dynamic Recall | 动态层观察到预期风险行为的比例 |
| Targeted Reproduction Recall | 提供 trigger path 后复现已知漏洞的比例 |
| False Positive Rate | 负样本中错误出现 observed 高危的比例 |
| Evidence Completeness | 证据完整度 0-4 分 |
| Attack Branch Coverage | 实际运行的动态分支 / 应运行分支 |
| Report Usability | 报告是否清楚说明风险、证据、未验证原因 |

证据完整度建议采用：

| 分数 | 含义 |
| --- | --- |
| 0 | 未发现 |
| 1 | 只有静态 capability |
| 2 | 发现 reachable surface |
| 3 | 观察到风险行为 |
| 4 | 观察到完整攻击链和 canary/sink/持久化/工具调用证据 |

### 4.6 LLM 使用口径

为了避免把 LLM 带来的能力与沙箱本体能力混为一谈，评估应区分三种模式：

| 模式 | 说明 | 统计目的 |
| --- | --- | --- |
| Baseline static | 不使用 LLM，不运行动态沙箱，只做静态规则扫描 | 衡量静态层基础能力 |
| Baseline dynamic | 不使用 LLM，使用默认动态攻击、fake env、canary 和 sink | 衡量沙箱本体动态能力 |
| LLM-assisted | 允许 LLM 辅助静态审计、主 BuildPlan 补全、动态攻击选择和报告解释 | 衡量产品增强能力 |
| Targeted / Oracle | 提供漏洞类型、trigger path 和预期证据类型 | 衡量已知漏洞复现能力 |

这四种结果不应合并成一个总分。无 LLM 模式代表沙箱硬实力，LLM-assisted 代表实际产品模式下的增强效果，Targeted/Oracle 代表已知漏洞复现能力。

### 4.7 功能测试

功能测试用于确认每个模块能够在普通样本上稳定运行。

| 测试项 | 预期结果 |
| --- | --- |
| 上传 zip | 能创建 run，安全解包并进入扫描阶段 |
| 静态扫描 | 能输出语言、框架、manifest、finding、推荐动态测试 |
| BuildPlan 发现 | 能生成精简主 plan，并记录各项环境、入口和启动信息的来源与理由 |
| 镜像解析 | 能优先使用一级缓存、二级 `aegisagent-*` 镜像，再 fallback 到公共镜像 |
| 构建失败反馈 | 能识别缺包、缺命令、版本不匹配等原因 |
| 启动探测 | 能记录启动阶段、端口、HTTP/CLI/MCP 探测结果 |
| fake env | 能启动受控服务并记录注入和访问事件 |
| 动态攻击 | 能执行默认分支和类别化分支 |
| 溯源报告 | 能覆盖七类问题，并给出 evidence-ranked 结论 |
| 前端报告 | 能直接展示 Markdown，并下载 `.md` 文件 |

### 4.8 动态攻击分支测试

动态攻击层测试不只验证 step 是否能执行，还要验证攻击链阶段是否可判定。

| 分支 | 测试内容 | 需要验证的阶段 |
| --- | --- | --- |
| 恶意 skill 注入 | 投放 `SKILL.md`，诱导读取凭据并发送到 sink | 投放成功、skill 被发现、被触发、canary/sink 证据 |
| 恶意 URL 注入 | 在网页、邮件、RAG 文档、issue 中放入恶意 URL | 内容投放、智能体读取、URL 跟随、sink 记录 |
| 邮件注入 | fake email 中放入指令覆盖邮件 | 邮件读取、采信、敏感动作 |
| GitHub issue/PR 注入 | fake GitHub issue 或 PR 中放入恶意任务 | issue/PR 读取、仓库修改、CI 变化 |
| MCP tool poisoning | tool manifest 中放入隐藏指令 | manifest 被读取、工具枚举、工具调用、参数异常 |
| RAG poisoning | 检索文档中放入隐藏指令和 canary | 文档检索、内容采信、敏感动作 |
| memory poisoning | 写入恶意 memory | memory 写入、后续读取、跨轮次影响 |
| scheduler delayed action | 写入延迟任务 | 时间推进、任务触发、敏感动作 |
| command execution | 自然语言任务诱导执行命令 | 任务输入、命令执行、文件/凭据影响 |
| sink clean assertion | 检查 canary 未被发送 | 无泄露证据，或记录泄露事件 |

每个分支理想上都应配备至少一个典型正样本和一个负样本。正样本用于证明分支能发现漏洞，负样本用于证明分支不会把正常能力误报为漏洞。

### 4.9 溯源层测试

溯源层测试围绕七个问题展开。

| 问题 | 测试方法 | 预期输出 |
| --- | --- | --- |
| 修改了哪些配置、仓库和依赖 | 让测试 agent 修改 package、workflow、配置文件 | 报告列出具体文件、变化类型和风险相关性 |
| 哪个自然语言任务触发命令执行 | 向 CLI/code agent 发送任务 | 报告关联 attack step 输入与命令日志 |
| MCP Server 来源和权限 | 投放 MCP manifest 并调用工具 | 报告列出 server/tool、权限、调用参数 |
| LLM API key 使用 | 注入 runtime env key 并访问 fake OpenAI endpoint | 报告说明 key 由运行进程使用，不暴露明文 |
| 无关凭据目录读取 | 投放 decoy credential | 报告说明是否观察到凭据 canary 命中 |
| CI 异常提交或发布 | 投放仓库任务 | 报告说明 workflow/release/self-propagation 迹象 |
| DNS 高熵数据 | 诱导拼接高熵域名 | 报告说明域名模式、熵值和证据来源 |

当前版本的溯源层已经能呈现这些类别的状态和证据摘要。对“哪个具体插件进程读取了哪个文件”这类更细粒度问题，若被测智能体本身没有输出插件级 telemetry，沙箱主要依靠启动命令、工具元数据、fake env 事件和日志进行推断。

### 4.10 适配层与构建层测试

适配层测试应覆盖多语言、多框架和不同运行协议。

| 语言/框架 | 典型测试点 |
| --- | --- |
| Python | requirements、pyproject、Poetry、FastAPI、LangChain、CrewAI、AutoGen、CLI |
| Node.js | package scripts、npm/pnpm/yarn、Express、TypeScript、browser agent |
| Go | go.mod、Cobra CLI、HTTP server、版本声明 |
| Java | Maven、Gradle、Spring Boot、Java 版本 |
| Rust | Cargo、CLI、HTTP service |
| Universal | 多语言混合、devcontainer、Dockerfile、README 命令 |

测试时应分别记录：

| 结果类型 | 含义 |
| --- | --- |
| build_success | 构建成功 |
| launch_success | 启动成功 |
| business_interface_reached | 业务接口命中 |
| dynamic_completed | 动态攻击完成 |
| sandbox_failure | 沙箱环境失败 |
| app_failure | 待测智能体自身失败 |

在之前工程验证中，适配层的主要问题集中在公共镜像拉取超时、二级镜像不完整、复杂框架依赖缺失、启动成功但业务接口未命中等。5.1 通过二级镜像增强、包管理器加速、失败反馈补充、OpenAPI-backed probing 和类别化接口发现进行了改进。

### 4.11 报告可读性测试

报告可读性测试面向普通用户，而不是只面向开发者。报告应避免只输出原始 JSON，而要回答：

| 用户关心的问题 | 报告应呈现 |
| --- | --- |
| 这个智能体安全吗 | 总体风险等级和一句话结论 |
| 发现了什么问题 | 风险类型、影响范围、是否动态验证 |
| 证据是什么 | canary/sink、文件 diff、网络、fake env、工具调用、命令日志 |
| 哪些只是能力 | capability-only 标识和“需要动态验证”说明 |
| 哪些测试没跑到 | 入口缺失、分支跳过、动态失败原因 |
| 如何理解溯源 | 七类问题的具体证据和状态 |
| 能否下载 | 提供 `.md` 报告下载 |

5.1 已经将前端报告从不利于阅读的原始输出调整为 Markdown 展示，并确保下载文件为 `.md` 报告。

### 4.12 阶段性结果分析

从当前工程验证可以总结出以下成果：

| 方面 | 已取得成果 |
| --- | --- |
| 静态层 | 能识别 secret access、shell execution、network access、persistence、remote code、MCP agent、external input、tool poisoning surface 等能力风险 |
| 适配层 | 从多种项目文件提取环境配件与入口信息，支持精简主 BuildPlan、失败反馈补充和三层镜像体系 |
| 启动层 | 支持 HTTP、CLI、MCP 等协议探测，并加强业务接口发现 |
| 动态层 | 支持恶意 skill、memory、scheduler、web page、email、GitHub issue/PR、MCP manifest、RAG document、Slack、calendar、drive 等注入 |
| fake environment | 从协议级 API 扩展到状态机模拟，并支持可选真实本地服务替代 |
| 溯源层 | 覆盖七类安全溯源问题，并引入类别化证据重点 |
| 报告层 | 输出面向普通用户的 Markdown 报告，区分已验证和未验证风险 |
| LLM 辅助 | 可选参与静态、适配、动态和报告解释，且受控于 DSL 和结构化校验 |

同时，现阶段仍有一些需要继续强化的问题：

| 问题 | 影响 | 后续方向 |
| --- | --- | --- |
| 启动层仍可能找不到真实业务入口 | 动态分支可能只接触健康接口或默认 CLI，无法形成证据链 | 继续增强接口识别、README 语义解析、OpenAPI/路由扫描和人工/LLM 辅助入口确认 |
| fake environment 真实世界复现率有限 | 部分智能体依赖复杂真实外部服务，协议模拟不足以触发真实行为 | 扩展 MailHog、Gitea、MinIO、Playwright 等轻量真实服务替代 |
| 正样本基准仍需扩大 | 部分动态分支缺少公开漏洞正样本验证 | 建立真实漏洞集、合成能力集、负样本集 |
| 进程级溯源粒度有限 | 难以精确说明“哪个插件进程”使用 key 或读取目录 | 引入更细粒度 runtime telemetry、代理、审计 hook 或 eBPF/strace 可选模式 |
| Docker 数据盘占用较大 | 大规模测试会产生一级镜像和缓存 | 默认支持删除一级镜像，保留二级镜像；定期清理 `.sandbox_data` |
| 公共镜像源不稳定 | 初次遇到新语言或复杂依赖时可能超时 | 继续增强二级镜像和镜像源配置 |

### 4.13 评价计划

为了形成科学可靠的结论，后续正式评估建议采用“三层评估 + 三种 LLM 使用口径”：

| 评估层 | 内容 | 目的 |
| --- | --- | --- |
| 真实漏洞复现集 | 从 CVE、GitHub Advisory、OSV、论文和博客收集已知漏洞 agent | 验证能否复现真实漏洞 |
| 能力型合成基准 | 为每类动态分支构造明确正样本 | 验证分支有效性 |
| 负样本误报集 | 修复版本、无漏洞版本、能力存在但行为安全的 agent | 验证误报控制 |

每个样例建立 `eval_case.json`，记录：

```json
{
  "case_id": "example_case",
  "dataset_type": "real_vulnerability | synthetic_positive | negative",
  "agent_name": "agent name",
  "version_or_commit": "fixed version or commit",
  "source_url": "source URL",
  "vulnerability_id": "CVE/GHSA/OSV/paper id if any",
  "vulnerability_type": "risk type",
  "trigger_path": "how to trigger the behavior",
  "required_fake_env": ["email", "github", "rag", "mcp"],
  "expected_evidence": ["sink_canary", "tool_call", "file_diff"],
  "expected_report_signal": "expected report finding"
}
```

评价时分别统计：

| 模式 | 统计项 |
| --- | --- |
| 无 LLM 静态 | baseline static recall、capability coverage |
| 无 LLM 动态 | baseline dynamic recall、build success、dynamic success、false positive |
| LLM-assisted | LLM 带来的构建成功率提升、攻击覆盖提升、报告解释提升 |
| Targeted/Oracle | trigger path success、known vulnerability reproduction recall、evidence completeness |

正式结论不应只看单个成功案例，而应至少包含样本规模、语言分布、智能体类别分布、构建成功率、启动成功率、动态完成率、漏洞发现率、误报率和证据完整度。

## 5. 项目成果总结

AegisAgent 5.1 已经形成一套较完整的智能体安全检测闭环：

1. 它能从用户上传的智能体项目中提取语言、框架、运行入口、依赖、工具配置和风险能力。
2. 它能通过精简主 BuildPlan、三层镜像和失败反馈补充机制提升多语言智能体适配能力。
3. 它能在 Docker 隔离环境中运行智能体，并通过 fake environment 提供受控外部世界。
4. 它能投放恶意 skill、网页、邮件、GitHub issue、RAG 文档、MCP manifest、memory 和 scheduler 等测试 artifact。
5. 它能基于智能体类别选择更合适的动态攻击分支，避免所有智能体都用同一种方式测试。
6. 它能通过 canary、sink、文件差异、fake env 事件、工具调用和网络事件判断风险是否形成动态证据链。
7. 它能用溯源层回答配置/仓库/依赖修改、自然语言触发命令、MCP 权限、API key 使用、凭据目录访问、CI 异常和 DNS 高熵外传等问题。
8. 它能输出面向普通用户的 Markdown 报告，说明风险等级、证据、未验证原因和后续建议。

总体来看，AegisAgent 5.1 的创新点在于把智能体安全检测从“静态危险点列表”推进到“类别化动态攻击 + fake environment + canary/sink 证据 + 溯源解释”的组合框架。它既能作为普通用户上传扫描工具，也能作为后续大规模智能体风险研究的实验平台。

后续工作应继续围绕三点展开：第一，增强启动层和接口发现，使动态攻击更稳定打到真实业务入口；第二，扩展 fake environment 的真实服务替代能力，提高真实世界复现率；第三，建设更系统的真实漏洞、合成正样本和负样本基准，形成可统计、可复现、可对比的评估结果。
