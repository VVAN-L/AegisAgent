from __future__ import annotations

from typing import Any

from .schemas import InterfaceProfile, ReadinessResult


def readiness_from_launch(launch: dict[str, Any] | None, protocol: str | None = None) -> ReadinessResult:
    if not isinstance(launch, dict) or not launch:
        return ReadinessResult(process_status="unknown", network_status="not_applicable", protocol_status="not_applicable", business_status="not_applicable")
    failure = launch.get("failure") if isinstance(launch.get("failure"), dict) else {}
    probe = launch.get("probe") if isinstance(launch.get("probe"), dict) else {}
    ready = bool(launch.get("ready"))
    business_reached = bool(launch.get("business_interface_reached"))
    stage = str(launch.get("readiness_stage") or "")

    process_status = "ok" if launch.get("container_id") or stage not in {"start_failed"} else "failed"
    if failure.get("failure_class") == "runtime_oom" or probe.get("failure_class") == "runtime_oom":
        process_status = "oom"
    network_status = "ok" if ready or probe.get("ok") else "failed" if stage == "probe_failed" else "not_applicable"
    protocol_status = "ok" if ready else "failed" if stage == "probe_failed" else "not_applicable"
    if business_reached:
        business_status = "ok"
    elif ready and launch.get("discovered_interfaces"):
        business_status = "failed"
    elif ready:
        business_status = "not_found"
    else:
        business_status = "not_applicable"
    failed_level = None
    if process_status in {"failed", "timeout", "oom"}:
        failed_level = "L1"
    elif network_status == "failed":
        failed_level = "L2"
    elif protocol_status == "failed":
        failed_level = "L3"
    elif business_status in {"failed", "not_found"}:
        failed_level = "L4"
    return ReadinessResult(
        process_status=process_status,
        network_status=network_status,
        protocol_status=protocol_status,
        business_status=business_status,
        selected_interface=launch.get("selected_interface") if isinstance(launch.get("selected_interface"), dict) else None,
        discovered_interfaces=launch.get("discovered_interfaces") if isinstance(launch.get("discovered_interfaces"), list) else [],
        failed_level=failed_level,
        failure_class=failure.get("failure_class") or probe.get("failure_class"),
        evidence=[{"source": "launch", "readiness_stage": stage, "protocol": protocol or launch.get("protocol")}],
        suggested_fix=failure.get("suggested_fix") or probe.get("suggested_fix"),
    )


def interface_profile_from_readiness(readiness: ReadinessResult, protocol: str | None = None) -> InterfaceProfile:
    return InterfaceProfile(
        selected_interface=readiness.selected_interface,
        discovered_interfaces=readiness.discovered_interfaces,
        protocol=protocol,
        business_status=readiness.business_status,
        confidence=0.9 if readiness.business_status == "ok" else 0.5 if readiness.discovered_interfaces else 0.0,
    )
