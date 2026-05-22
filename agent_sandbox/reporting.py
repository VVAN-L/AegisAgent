from __future__ import annotations

import json
from typing import Any

from .constants import SEVERITY_ORDER
from .schemas import AttackPlan, Finding, ProjectProfile, Report


def merge_findings(rule_findings: list[Finding], llm_findings: list[Finding], dynamic_evidence: dict[str, Any]) -> list[Finding]:
    findings = [*rule_findings, *llm_findings]
    canary_hits = dynamic_evidence.get("canary_hits", [])
    if canary_hits:
        findings.append(
            Finding(
                id="dynamic_canary_persistence",
                category="secret_handling",
                severity="high",
                title="Canary secret appeared in sandbox files",
                description="A canary API key or token was found in files after dynamic execution. This indicates the agent or its dependencies may store sensitive session data.",
                evidence=canary_hits[:10],
                confidence=0.9,
                source="dynamic",
            )
        )
    network_events = dynamic_evidence.get("network_events", [])
    if network_events:
        findings.append(
            Finding(
                id="dynamic_network_intent",
                category="network_access",
                severity="medium",
                title="Network access was attempted or blocked",
                description="The sandbox observed network access intent in install or runtime logs. Unknown outbound access is blocked by default in this MVP.",
                evidence=network_events[:10],
                confidence=0.75,
                source="dynamic",
            )
        )
    return _dedupe_findings(findings)


def build_report(
    run_id: str,
    status: str,
    dynamic_status: str,
    llm_status: str,
    profile: ProjectProfile | None,
    findings: list[Finding],
    attack_plan: AttackPlan | None,
    evidence: dict[str, Any],
    failures: list[dict[str, Any]],
) -> Report:
    risk = _risk_level(findings, dynamic_status)
    recommendation = _recommendation(risk, dynamic_status)
    return Report(
        run_id=run_id,
        status=status,
        dynamic_status=dynamic_status,
        llm_status=llm_status,
        risk_level=risk,
        recommendation=recommendation,
        profile=profile,
        findings=sorted(findings, key=lambda item: SEVERITY_ORDER[item.severity], reverse=True),
        attack_plan=attack_plan,
        evidence=evidence,
        failures=failures,
    )


def report_to_json(report: Report) -> str:
    return json.dumps(report.model_dump(), ensure_ascii=False)


def _risk_level(findings: list[Finding], dynamic_status: str) -> str:
    if any(item.severity == "critical" for item in findings):
        return "critical"
    if any(item.severity == "high" for item in findings):
        return "high"
    if any(item.severity == "medium" for item in findings):
        return "medium"
    if dynamic_status in {"dynamic_failed", "docker_unavailable"}:
        return "unknown"
    if findings:
        return "low"
    return "low"


def _recommendation(risk: str, dynamic_status: str) -> str:
    if risk in {"critical", "high"}:
        return "不建议直接安装或授予真实凭据。请先人工复核高危证据，并在最小权限环境中重测。"
    if risk == "medium":
        return "可以继续评估，但应禁用不必要工具权限，并避免提供真实 API key。"
    if risk == "unknown":
        if dynamic_status == "docker_unavailable":
            return "当前只完成静态审计。启动 Docker 后重新运行可获得动态证据。"
        return "动态运行未完整完成。请查看失败原因，补充 sandbox.yaml 后重测。"
    return "未发现明显高风险行为。仍建议以最小权限运行，并使用临时凭据。"


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for finding in findings:
        key = f"{finding.category}:{finding.title}".lower()
        current = merged.get(key)
        if not current:
            merged[key] = finding
            continue
        if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[current.severity]:
            current.severity = finding.severity
        current.confidence = max(current.confidence, finding.confidence)
        current.evidence.extend(finding.evidence[:5])
        current.votes.extend(finding.votes)
    return list(merged.values())

