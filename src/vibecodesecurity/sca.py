from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .models import Finding

SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "moderate": "MEDIUM",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def run_local_sca(target: Path, timeout: int = 30) -> tuple[list[Finding], dict[str, Any]]:
    """Run local package-manager security audits when lockfiles & CLIs exist."""
    findings: list[Finding] = []
    summary: dict[str, Any] = {"composer": "skipped", "npm": {}}

    # 1. Composer audit
    if (target / "composer.lock").exists() and shutil.which("composer"):
        try:
            proc = subprocess.run(
                ["composer", "audit", "--no-interaction", "--format=json"],
                cwd=str(target),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            data = _try_json(proc.stdout)
            if isinstance(data, dict):
                advisories = data.get("advisories", {}) or {}
                count = 0
                for pkg, items in advisories.items():
                    for item in items if isinstance(items, list) else []:
                        count += 1
                        sev = SEV_MAP.get(str(item.get("severity", "high")).lower(), "HIGH")
                        cve = item.get("cve") or item.get("advisoryId") or ""
                        findings.append(
                            Finding(
                                rule_id="VULNERABLE-DEPENDENCY",
                                severity=sev,
                                file="composer.lock",
                                line=1,
                                cwe="CWE-1104",
                                title=f"Vulnerable Composer package: {pkg} ({cve})",
                                message=str(item.get("title", "Known security advisory")),
                                fix=f"Upgrade {pkg} to a patched version (see composer audit).",
                                source="sca-composer",
                            )
                        )
                summary["composer"] = {"status": "ok", "vulnerabilities": count}
            else:
                summary["composer"] = {"status": "unavailable"}
        except (OSError, subprocess.SubprocessError):
            summary["composer"] = {"status": "error"}

    # 2. npm audit (root + immediate subdirectories like bridge/)
    if shutil.which("npm"):
        npm_dirs: list[Path] = []
        if (target / "package-lock.json").exists():
            npm_dirs.append(target)
        for child in sorted(target.iterdir()):
            if child.is_dir() and child.name not in {"node_modules", "vendor", ".git", "storage"}:
                if (child / "package-lock.json").exists():
                    npm_dirs.append(child)

        for d in npm_dirs:
            rel_lock = (d / "package-lock.json").relative_to(target).as_posix()
            try:
                proc = subprocess.run(
                    ["npm", "audit", "--omit=dev", "--json"],
                    cwd=str(d),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                data = _try_json(proc.stdout)
                if isinstance(data, dict) and "vulnerabilities" in data:
                    vulns = data.get("vulnerabilities", {}) or {}
                    count = 0
                    for pkg, info in vulns.items():
                        if not isinstance(info, dict):
                            continue
                        count += 1
                        sev = SEV_MAP.get(str(info.get("severity", "high")).lower(), "HIGH")
                        fix_info = info.get("fixAvailable")
                        fix_text = (
                            f"Run `npm audit fix` in `{d.relative_to(target).as_posix()}`."
                            if fix_info
                            else f"Review and upgrade `{pkg}` manually."
                        )
                        findings.append(
                            Finding(
                                rule_id="VULNERABLE-DEPENDENCY",
                                severity=sev,
                                file=rel_lock,
                                line=1,
                                cwe="CWE-1104",
                                title=f"Vulnerable npm package: {pkg}",
                                message=f"npm audit reported {sev.lower()} vulnerability in {pkg}.",
                                fix=fix_text,
                                source="sca-npm",
                            )
                        )
                    summary["npm"][rel_lock] = {"status": "ok", "vulnerabilities": count}
                else:
                    summary["npm"][rel_lock] = {"status": "unavailable"}
            except (OSError, subprocess.SubprocessError):
                summary["npm"][rel_lock] = {"status": "error"}

    # 3. Python pip-audit (optional local tool)
    if (target / "requirements.txt").exists() and shutil.which("pip-audit"):
        try:
            proc = subprocess.run(
                ["pip-audit", "-r", "requirements.txt", "--format", "json"],
                cwd=str(target),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            data = _try_json(proc.stdout)
            if isinstance(data, dict) and isinstance(data.get("dependencies"), list):
                count = 0
                for dep in data["dependencies"]:
                    pkg = dep.get("name", "unknown")
                    for v in dep.get("vulns", []) or []:
                        count += 1
                        vid = v.get("id", "")
                        fixes = ", ".join(v.get("fix_versions", []) or [])
                        findings.append(
                            Finding(
                                rule_id="VULNERABLE-DEPENDENCY",
                                severity="HIGH",
                                file="requirements.txt",
                                line=1,
                                cwe="CWE-1104",
                                title=f"Vulnerable Python package: {pkg} ({vid})",
                                message=str(v.get("description", "Known vulnerability"))[:200],
                                fix=f"Upgrade {pkg} to {fixes}." if fixes else f"Upgrade {pkg} to a patched release.",
                                source="sca-python",
                            )
                        )
                summary["python"] = {"status": "ok", "vulnerabilities": count}
        except (OSError, subprocess.SubprocessError):
            summary["python"] = {"status": "error"}

    # 4. Go govulncheck (optional local tool)
    if (target / "go.mod").exists() and shutil.which("govulncheck"):
        try:
            proc = subprocess.run(
                ["govulncheck", "./..."],
                cwd=str(target),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode != 0 and "Vulnerability #" in proc.stdout:
                findings.append(
                    Finding(
                        rule_id="VULNERABLE-DEPENDENCY",
                        severity="HIGH",
                        file="go.mod",
                        line=1,
                        cwe="CWE-1104",
                        title="Go govulncheck reported reachable vulnerabilities",
                        message="Run `govulncheck ./...` locally for full call-stack details.",
                        fix="Upgrade the affected Go modules and re-run `govulncheck ./...`.",
                        source="sca-go",
                    )
                )
                summary["go"] = {"status": "ok", "vulnerabilities": 1}
            else:
                summary["go"] = {"status": "ok", "vulnerabilities": 0}
        except (OSError, subprocess.SubprocessError):
            summary["go"] = {"status": "error"}

    return findings, summary


def _try_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
