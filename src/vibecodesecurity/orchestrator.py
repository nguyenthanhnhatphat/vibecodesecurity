from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .models import Finding

SEMGREP_SEV = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}
TRIVY_SEV = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "INFO",
}


def run_semgrep(target: Path, timeout: int = 120) -> tuple[list[Finding], dict[str, Any]]:
    """Optionally run local Semgrep CLI and normalize results into Finding objects."""
    if not shutil.which("semgrep"):
        return [], {"status": "not_installed"}
    try:
        proc = subprocess.run(
            ["semgrep", "--config", "auto", "--json", "--quiet", str(target)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        data = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return [], {"status": "error"}

    findings: list[Finding] = []
    for item in data.get("results", []) or []:
        extra = item.get("extra", {}) or {}
        raw_path = str(item.get("path", ""))
        try:
            rel = Path(raw_path).resolve().relative_to(target.resolve()).as_posix()
        except ValueError:
            rel = raw_path
        sev = SEMGREP_SEV.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM")
        check_id = str(item.get("check_id", "semgrep-rule"))
        line_no = int((item.get("start") or {}).get("line") or 1)
        msg = str(extra.get("message", "Semgrep finding"))
        findings.append(
            Finding(
                rule_id=f"SEMGREP-{check_id.split('.')[-1].upper()}",
                severity=sev,
                file=rel,
                line=line_no,
                title=f"Semgrep: {check_id.split('.')[-1]}",
                message=msg[:300],
                fix="Review Semgrep rule guidance and remediate the flagged pattern.",
                source="semgrep",
            )
        )
    return findings, {"status": "ok", "findings": len(findings)}


def run_trivy(target: Path, timeout: int = 120) -> tuple[list[Finding], dict[str, Any]]:
    """Optionally run local Trivy filesystem scan (SCA + secrets + misconfig)."""
    if not shutil.which("trivy"):
        return [], {"status": "not_installed"}
    try:
        proc = subprocess.run(
            ["trivy", "fs", "--format", "json", "--quiet", "--scanners", "vuln,secret", str(target)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        data = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return [], {"status": "error"}

    findings: list[Finding] = []
    for res in data.get("Results", []) or []:
        rel = str(res.get("Target", ""))
        for vuln in res.get("Vulnerabilities", []) or []:
            sev = TRIVY_SEV.get(str(vuln.get("Severity", "HIGH")).upper(), "HIGH")
            vid = str(vuln.get("VulnerabilityID", "CVE"))
            pkg = str(vuln.get("PkgName", "package"))
            fixed = str(vuln.get("FixedVersion", "")).strip()
            findings.append(
                Finding(
                    rule_id="VULNERABLE-DEPENDENCY",
                    severity=sev,
                    file=rel,
                    line=1,
                    cwe="CWE-1104",
                    title=f"Trivy: {pkg} ({vid})",
                    message=str(vuln.get("Title") or vuln.get("Description") or "Known vulnerability")[:240],
                    fix=f"Upgrade {pkg} to {fixed}." if fixed else f"Upgrade {pkg} to a patched release.",
                    source="trivy",
                )
            )
        for sec in res.get("Secrets", []) or []:
            sev = TRIVY_SEV.get(str(sec.get("Severity", "CRITICAL")).upper(), "CRITICAL")
            findings.append(
                Finding(
                    rule_id="HARDCODED-SECRET",
                    severity=sev,
                    file=rel,
                    line=int(sec.get("StartLine") or 1),
                    cwe="CWE-798",
                    title=f"Trivy secret: {sec.get('RuleID', 'secret')}",
                    message=str(sec.get("Title", "Secret detected by Trivy")),
                    fix="Remove the secret from source control and rotate it immediately.",
                    snippet="[REDACTED]",
                    source="trivy",
                )
            )
    return findings, {"status": "ok", "findings": len(findings)}
