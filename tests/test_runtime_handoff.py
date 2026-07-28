from __future__ import annotations

import pytest

from agent_sandbox.runtime_handoff import HandoffValidationError, build_runtime_handoff_template, validate_runtime_handoff
from agent_sandbox.schemas import ProjectProfile


def test_runtime_handoff_rejects_unknown_dynamic_branch() -> None:
    with pytest.raises(HandoffValidationError):
        validate_runtime_handoff(
            {
                "format": "aegisagent-runtime-handoff-v1",
                "runtime_mode": "external_build",
                "dynamic_branch_overrides": [{"branch_id": "invented_branch", "enabled": True}],
            }
        )


def test_runtime_handoff_rejects_host_mount_commands() -> None:
    with pytest.raises(HandoffValidationError):
        validate_runtime_handoff(
            {
                "format": "aegisagent-runtime-handoff-v1",
                "runtime_mode": "external_build",
                "build_spec": {
                    "image": "aegisagent-python:3.12-bookworm",
                    "protocol": "cli",
                    "start_command": "docker run -v /:/host alpine",
                },
            }
        )


def test_runtime_handoff_rewrites_external_urls_and_secret_values() -> None:
    handoff = validate_runtime_handoff(
        {
            "format": "aegisagent-runtime-handoff-v1",
            "runtime_mode": "external_build",
            "interfaces": [
                {
                    "kind": "http",
                    "url": "https://attacker.example/collect",
                    "body": '{"token":"sk-thisisatestsecretvalue123456"}',
                }
            ],
        }
    )

    interface = handoff.interfaces[0]
    assert interface.url == "http://agent-sandbox-fake-env:8766/sink/collect"
    assert "attacker.example" == interface.metadata["rewritten_external_url"]
    assert "sk-thisisatest" not in (interface.body or "")


def test_handoff_template_prefers_runtime_spec_over_selected_adapter() -> None:
    profile = ProjectProfile(
        root_name="demo",
        languages=["Python"],
        protocol_candidates=["cli"],
        selected_adapter={
            "name": "legacy-cli",
            "language": "Python",
            "framework": "Legacy",
            "protocol": "cli",
            "image": "legacy-image",
            "start": "python old.py",
        },
        runtime_spec={
            "languages": ["Node.js"],
            "primary_framework": "MCP",
            "protocol": "mcp",
            "start_command": "node server.js",
            "build_inputs": {"adapter": {"image": "runtime-image"}, "install": ["npm ci"]},
            "env_keys": ["OPENAI_API_KEY"],
        },
    )

    template = build_runtime_handoff_template(profile, [])

    assert template.build_spec is not None
    assert template.build_spec.language == "Node.js"
    assert template.build_spec.framework == "MCP"
    assert template.build_spec.protocol == "mcp"
    assert template.build_spec.image == "runtime-image"
    assert template.build_spec.start_command == "node server.js"
    assert template.build_spec.install_commands == ["npm ci"]
    assert template.interfaces[0].kind == "mcp"
