# 智能体沙箱运行内核

后端优先的智能体沙箱 MVP。它接收 GitHub agent 压缩包，执行安全解包、静态扫描、可选多模型审计、Docker 轻量动态运行和默认攻击样例，最终输出风险报告。

## 启动

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn agent_sandbox.main:app --reload
```

打开 `http://127.0.0.1:8000/docs` 查看 API。

## API

- `POST /api/runs`：上传 zip，表单字段 `file` 必填，`providers` 可选。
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

