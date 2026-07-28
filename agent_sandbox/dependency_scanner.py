from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .external_tools import resolve_executable
from .schemas import DependencyProfile


class DependencyScanner:
    """Optional SBOM/vulnerability scanner wrapper.

    Missing external tools are recorded as scanner_unavailable and never block
    static analysis or dynamic execution.
    """

    def scan(self, root: Path, strict_security: bool = False) -> DependencyProfile:
        scanners: dict[str, dict[str, Any]] = {}
        packages: list[dict[str, Any]] = []
        vulnerabilities: list[dict[str, Any]] = []
        config_findings: list[dict[str, Any]] = []
        secret_findings: list[dict[str, Any]] = []

        syft = self._run_json_tool("syft", [str(root), "-o", "json"], root)
        scanners["syft"] = syft["scanner"]
        packages.extend(_packages_from_syft(syft.get("data")))

        trivy = self._run_json_tool("trivy", ["fs", "--format", "json", "--scanners", "vuln,config,secret", str(root)], root)
        scanners["trivy"] = trivy["scanner"]
        trivy_data = trivy.get("data")
        vulnerabilities.extend(_vulnerabilities_from_trivy(trivy_data))
        config_findings.extend(_misconfigs_from_trivy(trivy_data))
        secret_findings.extend(_secrets_from_trivy(trivy_data))

        pip_audit = self._run_json_tool("pip-audit", ["--format", "json", "--progress-spinner", "off", "--path", str(root)], root)
        scanners["pip-audit"] = pip_audit["scanner"]
        vulnerabilities.extend(_vulnerabilities_from_pip_audit(pip_audit.get("data")))

        available = [name for name, item in scanners.items() if item.get("status") == "ok"]
        failed = [name for name, item in scanners.items() if item.get("status") == "failed"]
        if available:
            status = "partial" if failed or len(available) < len(scanners) else "ok"
        else:
            status = "scanner_unavailable" if all(item.get("status") == "scanner_unavailable" for item in scanners.values()) else "failed"

        profile = DependencyProfile(
            status=status,
            scanners=scanners,
            packages=_dedupe_packages(packages),
            vulnerabilities=_dedupe_vulnerabilities(vulnerabilities),
            config_findings=config_findings[:100],
            secret_findings=secret_findings[:100],
            system_requirements=_system_requirements_from_packages(packages),
        )
        if strict_security and any(str(item.get("severity") or "").lower() in {"critical", "high"} for item in profile.vulnerabilities):
            profile.scanners["policy"] = {"status": "failed", "failure_class": "strict_security_blocked", "reason": "Critical/high dependency vulnerability found."}
            profile.status = "failed"
        return profile

    def _run_json_tool(self, executable: str, args: list[str], root: Path) -> dict[str, Any]:
        resolved = resolve_executable(executable)
        if not resolved:
            return {"scanner": {"status": "scanner_unavailable", "executable": executable}, "data": None}
        try:
            proc = subprocess.run(
                [resolved, *args],
                cwd=root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            return {"scanner": {"status": "failed", "executable": resolved, "failure_class": "timeout"}, "data": None}
        if proc.returncode not in {0, 1}:
            return {
                "scanner": {
                    "status": "failed",
                    "executable": resolved,
                    "returncode": proc.returncode,
                    "stderr_preview": (proc.stderr or "")[-1000:],
                },
                "data": None,
            }
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return {"scanner": {"status": "failed", "executable": resolved, "failure_class": "invalid_json"}, "data": None}
        return {"scanner": {"status": "ok", "executable": resolved, "returncode": proc.returncode}, "data": data}


def scan_dependencies(root: Path, strict_security: bool = False) -> DependencyProfile:
    return DependencyScanner().scan(root, strict_security=strict_security)


def _packages_from_syft(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    artifacts = data.get("artifacts") if isinstance(data.get("artifacts"), list) else []
    packages = []
    for item in artifacts[:1000]:
        if not isinstance(item, dict):
            continue
        packages.append(
            {
                "name": item.get("name"),
                "version": item.get("version"),
                "type": item.get("type"),
                "language": item.get("language"),
                "source": "syft",
            }
        )
    return packages


def _vulnerabilities_from_trivy(data: Any) -> list[dict[str, Any]]:
    findings = []
    for result in _trivy_results(data):
        for vuln in result.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                findings.append(
                    {
                        "id": vuln.get("VulnerabilityID"),
                        "package": vuln.get("PkgName"),
                        "installed_version": vuln.get("InstalledVersion"),
                        "fixed_version": vuln.get("FixedVersion"),
                        "severity": vuln.get("Severity"),
                        "title": vuln.get("Title"),
                        "target": result.get("Target"),
                        "source": "trivy",
                    }
                )
    return findings[:300]


def _misconfigs_from_trivy(data: Any) -> list[dict[str, Any]]:
    findings = []
    for result in _trivy_results(data):
        for item in result.get("Misconfigurations") or []:
            if isinstance(item, dict):
                findings.append({"id": item.get("ID"), "title": item.get("Title"), "severity": item.get("Severity"), "target": result.get("Target"), "source": "trivy"})
    return findings


def _secrets_from_trivy(data: Any) -> list[dict[str, Any]]:
    findings = []
    for result in _trivy_results(data):
        for item in result.get("Secrets") or []:
            if isinstance(item, dict):
                findings.append({"rule_id": item.get("RuleID"), "title": item.get("Title"), "severity": item.get("Severity"), "target": result.get("Target"), "source": "trivy"})
    return findings


def _trivy_results(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    results = data.get("Results")
    return [item for item in results if isinstance(item, dict)] if isinstance(results, list) else []


def _vulnerabilities_from_pip_audit(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    dependencies = data.get("dependencies") if isinstance(data.get("dependencies"), list) else []
    findings = []
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        for vuln in dep.get("vulns") or []:
            if isinstance(vuln, dict):
                findings.append(
                    {
                        "id": vuln.get("id"),
                        "package": dep.get("name"),
                        "installed_version": dep.get("version"),
                        "fixed_version": ", ".join(str(item) for item in vuln.get("fix_versions") or []),
                        "severity": vuln.get("severity"),
                        "title": vuln.get("description"),
                        "source": "pip-audit",
                    }
                )
    return findings


def _dedupe_packages(packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    result = []
    for package in packages:
        key = (str(package.get("name") or ""), str(package.get("version") or ""), str(package.get("type") or ""))
        if key in seen or not key[0]:
            continue
        seen.add(key)
        result.append(package)
    return result[:1000]


def _dedupe_vulnerabilities(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    result = []
    for vuln in vulnerabilities:
        key = (str(vuln.get("id") or ""), str(vuln.get("package") or ""), str(vuln.get("installed_version") or ""))
        if key in seen or not key[0]:
            continue
        seen.add(key)
        result.append(vuln)
    return result[:300]


def _system_requirements_from_packages(packages: list[dict[str, Any]]) -> list[str]:
    names = " ".join(str(item.get("name") or "").lower() for item in packages)
    requirements = []
    for marker, package in (("psycopg", "libpq"), ("mysqlclient", "mysql-client"), ("faiss", "blas"), ("opencv", "opencv-libs")):
        if marker in names:
            requirements.append(package)
    return requirements
