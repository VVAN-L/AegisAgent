from __future__ import annotations


PYTHON_311 = "aegisagent-python:3.12-bookworm"
PYTHON_312 = "aegisagent-python:3.12-bookworm"
NODE_22 = "aegisagent-node:22-bookworm"
BUN_1 = "oven/bun:1"
GO_124 = "aegisagent-go:1.24-bookworm"
GO_125 = "aegisagent-go:1.25-bookworm"
RUST_1 = "aegisagent-rust:1-bookworm"
JAVA_21 = "aegisagent-java:21-bookworm"
UNIVERSAL = "aegisagent-universal:linux"
SHELL_BASH = "bash:5.2"

OFFICIAL_IMAGES = {
    "python": "python:3.12-slim",
    "node": "node:22-bookworm",
    "bun": BUN_1,
    "go": "golang:1.25-bookworm",
    "rust": "rust:1-bookworm",
    "java": "maven:3.9-eclipse-temurin-21",
    "universal": "mcr.microsoft.com/devcontainers/universal:linux",
    "shell": SHELL_BASH,
}

MIRROR_IMAGES = {
    "python": "m.daocloud.io/docker.io/library/python:3.12-slim",
    "node": "m.daocloud.io/docker.io/library/node:22-bookworm",
    "bun": "m.daocloud.io/docker.io/oven/bun:1",
    "go": "m.daocloud.io/docker.io/library/golang:1.25-bookworm",
    "rust": "m.daocloud.io/docker.io/library/rust:1-bookworm",
    "java": "m.daocloud.io/docker.io/library/maven:3.9-eclipse-temurin-21",
    "universal": "m.daocloud.io/mcr.microsoft.com/devcontainers/universal:linux",
    "shell": "m.daocloud.io/docker.io/library/bash:5.2",
}

LOCAL_RESERVE_IMAGES = {
    "python": [PYTHON_312, PYTHON_311],
    "node": [NODE_22],
    "bun": [BUN_1],
    "go": [GO_125, GO_124],
    "rust": [RUST_1],
    "java": [JAVA_21],
    "shell": [UNIVERSAL, SHELL_BASH],
    "custom": [UNIVERSAL],
}

PUBLIC_FALLBACK_IMAGES = {
    "python": [MIRROR_IMAGES["python"], OFFICIAL_IMAGES["python"]],
    "node": [MIRROR_IMAGES["node"], OFFICIAL_IMAGES["node"]],
    "bun": [MIRROR_IMAGES["bun"], OFFICIAL_IMAGES["bun"]],
    "go": [MIRROR_IMAGES["go"], OFFICIAL_IMAGES["go"]],
    "rust": [MIRROR_IMAGES["rust"], OFFICIAL_IMAGES["rust"]],
    "java": [MIRROR_IMAGES["java"], OFFICIAL_IMAGES["java"]],
    "shell": [MIRROR_IMAGES["shell"], SHELL_BASH],
    "custom": [MIRROR_IMAGES["universal"], OFFICIAL_IMAGES["universal"]],
}
