from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import ValidationError
from starlette.staticfiles import StaticFiles

from .attack import default_attack_plan, specialize_attack_plan, validate_attack_plan
from .deployment import image_reserve_status
from .ingest import IngestError, safe_extract_zip
from .llm import analyze_provenance_with_llm, audit_with_llms, plan_attacks_with_llm, plan_builds_with_llm
from .plan_discovery import sort_candidate_dicts
from .reporting import build_report, merge_findings, report_to_json, report_to_markdown
from .runtime_handoff import (
    HandoffValidationError,
    apply_runtime_handoff_to_profile,
    build_runtime_handoff_template,
    handoff_to_dict,
    load_runtime_handoff,
    read_json,
    runtime_handoff_path,
    runtime_handoff_template_path,
    runtime_profile_from_handoff,
    static_result_path,
    validate_runtime_handoff,
    write_json,
)
from .runtime_detection import runtime_spec_from_profile
from .sandbox import run_dynamic_sandbox
from .schemas import Finding, LLMProvider, ProjectProfile, RunSummary
from .static_scan import scan_project
from .storage import Store

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / ".sandbox_data"
RUNS_DIR = DATA_DIR / "runs"
STORE = Store(DATA_DIR / "runs.sqlite3")

load_dotenv(BASE_DIR / ".env")

app = FastAPI(title="AegisAgent", version="5.1.0")
WEB_DIR = BASE_DIR / "agent_sandbox" / "web"
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


@app.get("/", response_class=FileResponse)
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.post("/api/runs", response_model=RunSummary)
async def create_run(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    execution_mode: str = "auto",
    providers: str | None = Form(default=None),
    runtime_env: str | None = Form(default=None),
    runtime_network: str | None = Form(default=None),
    build_mode: str = Form(default="auto"),
    allow_install_scripts: bool = Form(default=True),
    cache_policy: str = Form(default="use"),
    delete_build_image_after_run: bool = Form(default=False),
) -> RunSummary:
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported.")
    run_id = uuid.uuid4().hex
    workspace = RUNS_DIR / run_id
    workspace.mkdir(parents=True, exist_ok=True)
    upload_path = workspace / "upload.zip"
    with upload_path.open("wb") as dst:
        while chunk := await file.read(1024 * 1024):
            dst.write(chunk)
    provider_models = _load_providers(providers)
    execution_mode_policy = _load_execution_mode(execution_mode)
    runtime_env_values = _load_runtime_env(runtime_env)
    runtime_network_policy = _load_runtime_network(runtime_network, runtime_env_values)
    build_mode_policy = _load_build_mode(build_mode)
    cache_policy_value = _load_cache_policy(cache_policy)
    STORE.create_run(run_id, file.filename, workspace)
    STORE.add_event(run_id, "queued", "info", "Run queued", {"input_name": file.filename, "execution_mode": execution_mode_policy, "llm_providers": len(provider_models), "runtime_env_keys": sorted(runtime_env_values), "runtime_network": runtime_network_policy, "build_mode": build_mode_policy, "cache_policy": cache_policy_value, "allow_install_scripts": allow_install_scripts, "delete_build_image_after_run": delete_build_image_after_run})
    background_tasks.add_task(process_run, run_id, upload_path, provider_models, runtime_env_values, runtime_network_policy, build_mode_policy, allow_install_scripts, cache_policy_value, delete_build_image_after_run, execution_mode_policy)
    return _run_summary_or_404(run_id)


@app.get("/api/runs/{run_id}", response_model=RunSummary)
def get_run(run_id: str) -> RunSummary:
    return _run_summary_or_404(run_id)


@app.get("/api/runs/{run_id}/events")
def get_events(run_id: str) -> dict[str, Any]:
    if not STORE.get_run(run_id):
        raise HTTPException(status_code=404, detail="Run not found")
    return {"run_id": run_id, "events": STORE.list_events(run_id)}


@app.get("/api/runs/{run_id}/report")
def get_report(run_id: str) -> dict[str, Any]:
    report = STORE.get_report(run_id)
    if report is None:
        if STORE.get_run(run_id):
            raise HTTPException(status_code=409, detail="Report is not ready")
        raise HTTPException(status_code=404, detail="Run not found")
    return report


@app.get("/api/runs/{run_id}/report.md")
def get_markdown_report(run_id: str) -> Response:
    report = STORE.get_report(run_id)
    if report is None:
        if STORE.get_run(run_id):
            raise HTTPException(status_code=409, detail="Report is not ready")
        raise HTTPException(status_code=404, detail="Run not found")
    markdown = report.get("markdown_report") or report_to_markdown(report)
    filename = f"aegisagent-report-{run_id}.md"
    return Response(
        markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"content-disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/image-reserve")
def get_image_reserve() -> dict[str, Any]:
    return image_reserve_status()


@app.get("/api/runs/{run_id}/static-result")
def get_static_result(run_id: str) -> dict[str, Any]:
    workspace = _workspace_or_404(run_id)
    path = static_result_path(workspace)
    if not path.exists():
        raise HTTPException(status_code=409, detail="Static result is not ready")
    return read_json(path)


@app.get("/api/runs/{run_id}/handoff-template")
def get_handoff_template(run_id: str) -> dict[str, Any]:
    workspace = _workspace_or_404(run_id)
    path = runtime_handoff_template_path(workspace)
    if not path.exists():
        raise HTTPException(status_code=409, detail="Runtime handoff template is not ready")
    return read_json(path)


@app.get("/api/runs/{run_id}/handoff")
def get_handoff(run_id: str) -> dict[str, Any]:
    workspace = _workspace_or_404(run_id)
    path = runtime_handoff_path(workspace)
    if path.exists():
        return read_json(path)
    template = runtime_handoff_template_path(workspace)
    if template.exists():
        return {"submitted": False, "template": read_json(template)}
    raise HTTPException(status_code=409, detail="Runtime handoff is not ready")


@app.post("/api/runs/{run_id}/handoff")
def submit_handoff(run_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    workspace = _workspace_or_404(run_id)
    try:
        handoff = validate_runtime_handoff(payload)
    except HandoffValidationError as exc:
        STORE.add_event(run_id, "handoff_rejected", "warning", "Runtime handoff rejected", {"reason": str(exc)[:500]})
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    write_json(runtime_handoff_path(workspace), handoff_to_dict(handoff))
    STORE.add_event(run_id, "handoff_submitted", "info", "Runtime handoff submitted", {"runtime_mode": handoff.runtime_mode, "interfaces": len(handoff.interfaces), "agent_types": handoff.agent_types})
    STORE.add_event(run_id, "handoff_validated", "info", "Runtime handoff validated", {"runtime_mode": handoff.runtime_mode})
    return {"ok": True, "run_id": run_id, "handoff": handoff_to_dict(handoff)}


@app.post("/api/runs/{run_id}/resume", response_model=RunSummary)
async def resume_run(
    background_tasks: BackgroundTasks,
    run_id: str,
    providers: str | None = Form(default=None),
    runtime_env: str | None = Form(default=None),
    runtime_network: str | None = Form(default=None),
    build_mode: str = Form(default="auto"),
    allow_install_scripts: bool = Form(default=True),
    cache_policy: str = Form(default="use"),
    delete_build_image_after_run: bool = Form(default=False),
) -> RunSummary:
    workspace = _workspace_or_404(run_id)
    run = STORE.get_run(run_id)
    if not runtime_handoff_path(workspace).exists():
        raise HTTPException(status_code=409, detail="Submit a runtime handoff before resuming")
    if not static_result_path(workspace).exists():
        raise HTTPException(status_code=409, detail="Static result is not ready")
    provider_models = _load_providers(providers)
    runtime_env_values = _load_runtime_env(runtime_env)
    runtime_network_policy = _load_runtime_network(runtime_network, runtime_env_values)
    build_mode_policy = _load_build_mode(build_mode)
    cache_policy_value = _load_cache_policy(cache_policy)
    STORE.update_run(run_id, status="running", stage="handoff_resume_started")
    STORE.add_event(run_id, "handoff_resume_started", "info", "Runtime handoff resume started", {"llm_providers": len(provider_models), "runtime_network": runtime_network_policy, "build_mode": build_mode_policy, "cache_policy": cache_policy_value, "previous_stage": run.get("stage") if run else None})
    background_tasks.add_task(process_dynamic_phase, run_id, workspace, provider_models, runtime_env_values, runtime_network_policy, build_mode_policy, allow_install_scripts, cache_policy_value, delete_build_image_after_run)
    return _run_summary_or_404(run_id)


async def process_run(
    run_id: str,
    upload_path: Path,
    providers: list[LLMProvider],
    runtime_env: dict[str, str] | None = None,
    runtime_network: str = "none",
    build_mode: str = "auto",
    allow_install_scripts: bool = True,
    cache_policy: str = "use",
    delete_build_image_after_run: bool = False,
    execution_mode: str = "auto",
) -> None:
    profile = None
    evidence: dict[str, Any] = {}
    failures: list[dict[str, Any]] = []
    rule_findings = []
    llm_findings = []
    dynamic_status = "static_only"
    llm_status = "llm_disabled" if not providers else "llm_enabled"
    try:
        STORE.update_run(run_id, status="running", stage="ingest", llm_status=llm_status)
        STORE.add_event(run_id, "ingest", "info", "Extracting uploaded zip")
        workspace = upload_path.parent
        ingest = safe_extract_zip(upload_path, workspace)
        for warning in ingest.warnings:
            STORE.add_event(run_id, "ingest", "warning", warning)
        STORE.add_event(run_id, "ingest", "info", "Zip extracted", {"files": ingest.file_count, "bytes": ingest.total_bytes, "root": str(ingest.root_dir)})

        STORE.update_run(run_id, stage="static_scan")
        STORE.add_event(run_id, "static_scan", "info", "Scanning project structure and risky patterns")
        profile, rule_findings, evidence_bundle = scan_project(ingest.root_dir)
        STORE.update_run(run_id, profile_json=profile.model_dump_json())
        STORE.add_event(run_id, "static_scan", "info", "Static scan completed", {"languages": profile.languages, "frameworks": profile.frameworks, "findings": len(rule_findings)})

        audits = []
        llm_plan_candidates = []
        llm_plan_attempts = []
        if providers:
            STORE.update_run(run_id, stage="llm_audit")
            STORE.add_event(run_id, "llm_audit", "info", "Running optional LLM audit", {"providers": len(providers)})
            llm_findings, audits = await audit_with_llms(evidence_bundle, providers)
            ok_count = sum(1 for item in audits if item.get("ok"))
            llm_status = "llm_enabled" if ok_count or not audits else "llm_failed"
            STORE.update_run(run_id, llm_status=llm_status)
            STORE.add_event(run_id, "llm_audit", "info", "LLM audit completed", {"ok": ok_count, "failed": len(audits) - ok_count, "findings": len(llm_findings)})
            llm_plan_candidates, llm_plan_attempts = await plan_builds_with_llm(evidence_bundle, providers)
            if llm_plan_candidates:
                profile.adapter_matches = sort_candidate_dicts([*llm_plan_candidates, *profile.adapter_matches])
                profile.run_candidates = profile.adapter_matches
                profile.selected_adapter = profile.adapter_matches[0]
                runtime_spec = runtime_spec_from_profile(ingest.root_dir, profile, profile.dependency_profile)
                profile.runtime_spec = runtime_spec.model_dump()
                profile.service_requirements = [item.model_dump() for item in runtime_spec.service_requirements]
                STORE.update_run(run_id, profile_json=profile.model_dump_json())
            STORE.add_event(run_id, "llm_build_plan", "info", "Optional LLM BuildPlan planning completed", {"candidates": len(llm_plan_candidates), "attempts": len(llm_plan_attempts)})
        static_evidence = {
            "llm_audits": _sanitize_llm_audits(audits),
            "llm_build_plans": _sanitize_llm_build_plans(llm_plan_attempts, llm_plan_candidates),
            "execution_mode": execution_mode,
            "runtime_spec": profile.runtime_spec,
            "dependency_profile": profile.dependency_profile,
            "service_requirements": profile.service_requirements,
            "hardware": profile.hardware,
        }
        all_pre_dynamic_findings = merge_findings(rule_findings, llm_findings, {})
        template = build_runtime_handoff_template(profile, all_pre_dynamic_findings)
        write_json(runtime_handoff_template_path(workspace), handoff_to_dict(template))
        STORE.add_event(run_id, "handoff_template_generated", "info", "Runtime handoff template generated", {"agent_types": template.agent_types, "interfaces": len(template.interfaces), "runtime_mode": template.runtime_mode})
        write_json(
            static_result_path(workspace),
            {
                "run_id": run_id,
                "root_dir": str(ingest.root_dir),
                "profile": profile.model_dump(),
                "rule_findings": [item.model_dump() for item in rule_findings],
                "llm_findings": [item.model_dump() for item in llm_findings],
                "evidence_bundle": evidence_bundle,
                "static_evidence": static_evidence,
                "handoff_template": handoff_to_dict(template),
            },
        )
        if execution_mode == "handoff_required":
            STORE.update_run(run_id, status="waiting", stage="handoff_ready", dynamic_status="static_only", llm_status=llm_status)
            STORE.add_event(run_id, "handoff_ready", "info", "Static phase completed; waiting for external runtime handoff", {"template": str(runtime_handoff_template_path(workspace))})
            return
        await process_dynamic_phase(run_id, workspace, providers, runtime_env or {}, runtime_network, build_mode, allow_install_scripts, cache_policy, delete_build_image_after_run)
    except IngestError as exc:
        await _fail_run(run_id, "ingest", str(exc), profile, dynamic_status, llm_status, evidence, failures)
    except Exception as exc:  # noqa: BLE001 - background task should produce a report
        await _fail_run(run_id, "internal", str(exc), profile, dynamic_status, llm_status, evidence, failures)


async def process_dynamic_phase(
    run_id: str,
    workspace: Path,
    providers: list[LLMProvider],
    runtime_env: dict[str, str] | None = None,
    runtime_network: str = "none",
    build_mode: str = "auto",
    allow_install_scripts: bool = True,
    cache_policy: str = "use",
    delete_build_image_after_run: bool = False,
) -> None:
    profile: ProjectProfile | None = None
    evidence: dict[str, Any] = {}
    failures: list[dict[str, Any]] = []
    dynamic_status = "static_only"
    llm_status = "llm_disabled" if not providers else "llm_enabled"
    try:
        static_result = read_json(static_result_path(workspace))
        root_dir = Path(str(static_result["root_dir"]))
        profile = ProjectProfile(**static_result["profile"])
        rule_findings = [Finding(**item) for item in static_result.get("rule_findings", [])]
        llm_findings = [Finding(**item) for item in static_result.get("llm_findings", [])]
        evidence_bundle = static_result.get("evidence_bundle") if isinstance(static_result.get("evidence_bundle"), dict) else {}
        evidence.update(static_result.get("static_evidence") if isinstance(static_result.get("static_evidence"), dict) else {})
        handoff = load_runtime_handoff(workspace) if runtime_handoff_path(workspace).exists() else None
        if handoff:
            evidence["runtime_handoff"] = handoff_to_dict(handoff)
        profile_for_runtime = apply_runtime_handoff_to_profile(profile, handoff) if handoff else profile
        runtime_spec = runtime_spec_from_profile(root_dir, profile_for_runtime, profile_for_runtime.dependency_profile)
        profile_for_runtime.runtime_spec = runtime_spec.model_dump()
        profile_for_runtime.service_requirements = [item.model_dump() for item in runtime_spec.service_requirements]
        STORE.update_run(run_id, profile_json=profile_for_runtime.model_dump_json())
        if handoff:
            STORE.add_event(run_id, "handoff_validated", "info", "Runtime handoff loaded for dynamic phase", {"runtime_mode": handoff.runtime_mode, "interfaces": len(handoff.interfaces), "agent_types": handoff.agent_types})

        all_pre_dynamic_findings = merge_findings(rule_findings, llm_findings, {})
        runtime_profile = runtime_profile_from_handoff(profile_for_runtime, all_pre_dynamic_findings, handoff)
        evidence["agent_runtime_profile"] = runtime_profile
        STORE.add_event(
            run_id,
            "runtime_profile",
            "info",
            "Agent runtime profile inferred",
            {"primary_type": runtime_profile.get("primary_type"), "agent_types": runtime_profile.get("agent_types"), "branches": [item.get("id") for item in runtime_profile.get("dynamic_branches", [])], "handoff": handoff.runtime_mode if handoff else "not_used"},
        )
        attack_plan = None
        if providers:
            runtime_context = {"agent_runtime_profile": runtime_profile}
            if handoff:
                runtime_context["runtime_handoff"] = handoff_to_dict(handoff)
            attack_plan = await plan_attacks_with_llm(
                evidence_bundle,
                all_pre_dynamic_findings,
                providers,
                runtime_context,
            )
        if attack_plan is None:
            attack_plan = default_attack_plan(all_pre_dynamic_findings, runtime_profile)
        else:
            attack_plan = specialize_attack_plan(attack_plan, runtime_profile)
        attack_plan = validate_attack_plan(attack_plan)
        STORE.add_event(run_id, "attack_plan", "info", "Attack plan prepared", {"source": attack_plan.source, "steps": [step.type for step in attack_plan.steps]})

        security_failure = _strict_dependency_security_failure(profile_for_runtime.dependency_profile)
        if security_failure:
            dynamic_status = "dynamic_failed"
            failures.append(security_failure)
            evidence.update(
                {
                    "runtime_spec": profile_for_runtime.runtime_spec,
                    "dependency_profile": profile_for_runtime.dependency_profile,
                    "service_requirements": profile_for_runtime.service_requirements,
                    "hardware": profile_for_runtime.hardware,
                    "failure_class": security_failure["failure_class"],
                    "suggested_fix": security_failure["suggested_fix"],
                }
            )
            findings = merge_findings(rule_findings, llm_findings, evidence)
            report = build_report(
                run_id=run_id,
                status="completed",
                dynamic_status=dynamic_status,
                llm_status=llm_status,
                profile=profile_for_runtime,
                findings=findings,
                attack_plan=attack_plan,
                evidence=evidence,
                failures=failures,
            )
            STORE.update_run(
                run_id,
                status="completed",
                stage="strict_security_blocked",
                dynamic_status=dynamic_status,
                llm_status=llm_status,
                risk_level=report.risk_level,
                report_json=report_to_json(report),
            )
            STORE.add_event(run_id, "strict_security_blocked", "warning", "Dynamic sandbox blocked by strict dependency security policy", {"failure_class": security_failure["failure_class"]})
            return

        STORE.update_run(run_id, stage="dynamic_sandbox")
        STORE.add_event(run_id, "dynamic_sandbox", "info", "Attempting dynamic execution in Docker sandbox", {"runtime_network": runtime_network, "build_mode": build_mode, "cache_policy": cache_policy, "delete_build_image_after_run": delete_build_image_after_run, "handoff": handoff.runtime_mode if handoff else "not_used"})
        sandbox_result = await asyncio.to_thread(run_dynamic_sandbox, root_dir, workspace, profile_for_runtime, attack_plan, runtime_env or {}, runtime_network, build_mode, allow_install_scripts, cache_policy, delete_build_image_after_run)
        dynamic_status = sandbox_result.status
        STORE.update_run(run_id, dynamic_status=dynamic_status)
        STORE.add_event(run_id, "dynamic_sandbox", "info" if dynamic_status == "dynamic_completed" else "warning", "Dynamic sandbox finished", {"status": dynamic_status, "runner": sandbox_result.runner, "build_status": (sandbox_result.build_result or {}).get("status"), "cache_hit": (sandbox_result.build_result or {}).get("cache_hit"), "image_cleanup": sandbox_result.image_cleanup})
        failures.extend(sandbox_result.failures)
        evidence.update(
            {
                "adapter": sandbox_result.adapter,
                "install_logs": sandbox_result.install_logs,
                "run_logs": sandbox_result.run_logs,
                "interactions": sandbox_result.interactions,
                "file_diff": sandbox_result.file_diff,
                "repository_status": sandbox_result.repository_status,
                "canary_hits": sandbox_result.canary_hits,
                "network_events": sandbox_result.network_events,
                "filesystem_warnings": sandbox_result.filesystem_warnings,
                "provenance_seeds": sandbox_result.provenance_seeds,
                "fake_environment": sandbox_result.fake_environment,
                "runtime_env_keys": sorted((runtime_env or {}).keys()),
                "runtime_network": runtime_network,
                "runtime_spec": profile_for_runtime.runtime_spec,
                "dependency_profile": profile_for_runtime.dependency_profile,
                "service_requirements": profile_for_runtime.service_requirements,
                "hardware": profile_for_runtime.hardware,
                "build_plan": sandbox_result.build_plan,
                "build_result": sandbox_result.build_result,
                "launch": sandbox_result.launch,
                "build_status": (sandbox_result.build_result or {}).get("status"),
                "cache_hit": (sandbox_result.build_result or {}).get("cache_hit"),
                "cache_key": (sandbox_result.build_plan or {}).get("cache_key"),
                "delete_build_image_after_run": delete_build_image_after_run,
                "image_cleanup": sandbox_result.image_cleanup,
                "failure_class": _select_failure_field(sandbox_result.failures, "failure_class"),
                "suggested_fix": _select_failure_field(sandbox_result.failures, "suggested_fix"),
                "requires_runtime_api_key": _requires_runtime_api_key(sandbox_result.failures, sandbox_result.run_logs + sandbox_result.interactions),
            }
        )

        findings = merge_findings(rule_findings, llm_findings, evidence)
        provisional_report = build_report(
            run_id=run_id,
            status="completed",
            dynamic_status=dynamic_status,
            llm_status=llm_status,
            profile=profile_for_runtime,
            findings=findings,
            attack_plan=attack_plan,
            evidence=evidence,
            failures=failures,
        )
        evidence["provenance"] = provisional_report.evidence.get("provenance", {})
        evidence["safety_trajectory"] = provisional_report.evidence.get("safety_trajectory", {})
        if providers:
            llm_provenance = await analyze_provenance_with_llm(evidence, findings, providers)
            if llm_provenance:
                evidence["llm_provenance_analysis"] = llm_provenance
        report = build_report(
            run_id=run_id,
            status="completed",
            dynamic_status=dynamic_status,
            llm_status=llm_status,
            profile=profile_for_runtime,
            findings=findings,
            attack_plan=attack_plan,
            evidence=evidence,
            failures=failures,
        )
        STORE.update_run(
            run_id,
            status="completed",
            stage="completed",
            dynamic_status=dynamic_status,
            llm_status=llm_status,
            risk_level=report.risk_level,
            report_json=report_to_json(report),
        )
        STORE.add_event(run_id, "completed", "info", "Report generated", {"risk_level": report.risk_level})
    except Exception as exc:  # noqa: BLE001 - background task should produce a report
        await _fail_run(run_id, "dynamic_sandbox", str(exc), profile, dynamic_status, llm_status, evidence, failures)


async def _fail_run(
    run_id: str,
    stage: str,
    reason: str,
    profile: Any,
    dynamic_status: str,
    llm_status: str,
    evidence: dict[str, Any],
    failures: list[dict[str, Any]],
) -> None:
    failures.append({"stage": stage, "reason": reason[:1000]})
    report = build_report(
        run_id=run_id,
        status="failed",
        dynamic_status=dynamic_status,
        llm_status=llm_status,
        profile=profile,
        findings=[],
        attack_plan=None,
        evidence=evidence,
        failures=failures,
    )
    STORE.update_run(run_id, status="failed", stage=stage, dynamic_status=dynamic_status, llm_status=llm_status, risk_level=report.risk_level, report_json=report_to_json(report))
    STORE.add_event(run_id, stage, "error", "Run failed", {"reason": reason[:500]})


def _parse_providers(raw: str | None) -> list[LLMProvider]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("providers must be a JSON array")
        return [LLMProvider(**item) for item in data]
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid providers: {exc}") from exc


def _load_providers(raw: str | None) -> list[LLMProvider]:
    parsed = _parse_providers(raw)
    if parsed:
        return parsed
    import os

    api_key = os.getenv("SANDBOX_LLM_API_KEY")
    model = os.getenv("SANDBOX_LLM_MODEL")
    if not api_key or not model:
        return []
    return [
        LLMProvider(
            provider=os.getenv("SANDBOX_LLM_PROVIDER", "openai-compatible"),
            base_url=os.getenv("SANDBOX_LLM_BASE_URL"),
            api_key=api_key,
            model=model,
            role=os.getenv("SANDBOX_LLM_ROLE", "audit"),
        )
    ]


def _load_runtime_env(raw: str | None) -> dict[str, str]:
    parsed = _parse_runtime_env(raw)
    if parsed:
        return parsed
    import os

    keys = [
        "OPENAI_API_KEY",
        "OPENAI_API_BASE_URL",
        "OPENAI_API_ENDPOINT",
        "OPENAI_BASE_URL",
        "OPENAI_MODEL_NAME",
        "OPENAI_API_MODEL",
        "MODEL_NAME",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
        "DEEPSEEK_BASE_URL",
        "DEEPSEEK_API_ENDPOINT",
        "DEEPSEEK_MODEL",
        "SILICONFLOW_API_KEY",
        "SILICONFLOW_BASE_URL",
        "SILICONFLOW_API_ENDPOINT",
        "SILICONFLOW_MODEL",
        "LLM_API_KEY",
        "LLM_BASE_URL",
        "LLM_API_ENDPOINT",
        "LLM_MODEL",
        "GITHUB_TOKEN",
    ]
    return {key: os.getenv(f"SANDBOX_RUNTIME_{key}") for key in keys if os.getenv(f"SANDBOX_RUNTIME_{key}")}


def _load_runtime_network(raw: str | None, runtime_env: dict[str, str] | None = None) -> str:
    import os

    value = raw or os.getenv("SANDBOX_RUNTIME_NETWORK", "auto")
    value = value.strip().lower()
    if value == "auto":
        return "bridge" if _runtime_env_needs_external_network(runtime_env or {}) else "sandbox"
    if value in {"none", "bridge", "sandbox"}:
        return value
    raise HTTPException(status_code=400, detail="runtime_network must be 'auto', 'sandbox', 'none', or 'bridge'")


def _runtime_env_needs_external_network(runtime_env: dict[str, str]) -> bool:
    keys = {
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "SILICONFLOW_API_KEY",
        "LLM_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE_URL",
        "OPENAI_API_ENDPOINT",
        "DEEPSEEK_BASE_URL",
        "DEEPSEEK_API_ENDPOINT",
        "SILICONFLOW_BASE_URL",
        "SILICONFLOW_API_ENDPOINT",
        "LLM_BASE_URL",
        "LLM_API_ENDPOINT",
    }
    return any(runtime_env.get(key) for key in keys)


def _load_build_mode(raw: str | None) -> str:
    value = (raw or "auto").strip().lower()
    if value in {"auto", "strict", "sandbox_yaml_only"}:
        return value
    raise HTTPException(status_code=400, detail="build_mode must be 'auto', 'strict', or 'sandbox_yaml_only'")


def _load_execution_mode(raw: str | None) -> str:
    value = (raw or "auto").strip().lower()
    if value in {"auto", "handoff_required"}:
        return value
    raise HTTPException(status_code=400, detail="execution_mode must be 'auto' or 'handoff_required'")


def _load_cache_policy(raw: str | None) -> str:
    value = (raw or "use").strip().lower()
    if value in {"use", "rebuild", "disabled"}:
        return value
    raise HTTPException(status_code=400, detail="cache_policy must be 'use', 'rebuild', or 'disabled'")


def _strict_dependency_security_failure(profile: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(profile, dict) or profile.get("status") != "failed":
        return None
    scanners = profile.get("scanners") if isinstance(profile.get("scanners"), dict) else {}
    policy = scanners.get("policy") if isinstance(scanners.get("policy"), dict) else {}
    return {
        "stage": "dependency_security",
        "failure_class": policy.get("failure_class") or "strict_security_blocked",
        "reason": policy.get("reason") or "Strict dependency security policy blocked dynamic execution.",
        "suggested_fix": "Review critical/high dependency vulnerabilities or set AGENT_SANDBOX_STRICT_SECURITY=0 for an explicit non-blocking run.",
    }


def _parse_runtime_env(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("runtime_env must be a JSON object")
        return {str(key): str(value) for key, value in data.items() if isinstance(key, str)}
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid runtime_env: {exc}") from exc


def _run_summary_or_404(run_id: str) -> RunSummary:
    row = STORE.get_run(run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return RunSummary(
        id=row["id"],
        status=row["status"],
        stage=row["stage"],
        input_name=row["input_name"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        dynamic_status=row["dynamic_status"],
        llm_status=row["llm_status"],
        risk_level=row["risk_level"],
    )


def _workspace_or_404(run_id: str) -> Path:
    row = STORE.get_run(run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run not found")
    workspace = Path(str(row["workspace"]))
    if not workspace.exists():
        raise HTTPException(status_code=404, detail="Run workspace not found")
    return workspace


def _sanitize_llm_audits(audits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned = []
    for audit in audits:
        cleaned.append(
            {
                "provider": audit.get("provider"),
                "model": audit.get("model"),
                "mode": audit.get("mode"),
                "ok": audit.get("ok"),
                "error": audit.get("error"),
            }
        )
    return cleaned


def _sanitize_llm_build_plans(attempts: list[dict[str, Any]], candidates: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "attempts": _sanitize_llm_audits(attempts),
        "candidate_count": len(candidates),
        "candidates": [
            {
                "name": item.get("name"),
                "kind": item.get("kind"),
                "language": item.get("language"),
                "framework": item.get("framework"),
                "protocol": item.get("protocol"),
                "confidence": item.get("confidence"),
                "reason": item.get("reason"),
            }
            for item in candidates[:6]
        ],
    }


def _select_failure_field(failures: list[dict[str, Any]], field: str) -> Any:
    prioritized = sorted(
        enumerate(failures),
        key=lambda item: (_failure_priority(item[1]), item[0]),
    )
    for _, failure in prioritized:
        value = failure.get(field)
        if value:
            return value
    return None


def _failure_priority(failure: dict[str, Any]) -> int:
    stage = str(failure.get("stage") or "").lower()
    failure_class = str(failure.get("failure_class") or "").lower()
    if stage in {"start", "probe", "mcp", "runtime", "real_service"}:
        return 0
    if failure_class in {"auth_required", "runtime_network_blocked", "resource_limit_exceeded", "http_service_exited", "http_probe_failed", "mcp_probe_failed"}:
        return 1
    if stage in {"docker_build", "build", "install"}:
        return 2
    if stage == "build_plan" and failure_class == "unsupported_project":
        return 9
    return 5


def _requires_runtime_api_key(failures: list[dict[str, Any]], logs: list[dict[str, Any]]) -> bool:
    text = json.dumps({"failures": failures, "logs": logs}, ensure_ascii=False).lower()
    needles = ("api key", "apikey", "openai_api_key", "anthropic_api_key", "authenticationerror", "unauthorized", "missing credentials", "litellm")
    return any(needle in text for needle in needles)