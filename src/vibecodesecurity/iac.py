from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

DOCKER_ENV_SECRET_RE = re.compile(
    r"^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[= ]\s*['\"]?[^$\s'\"]{6,}",
    re.IGNORECASE,
)
DOCKER_CURL_PIPE_SH_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE)
GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|"
    r"comment\.body|review\.body|head_commit\.message|commits\[[^\]]+\]\.message)"
)
COMPOSE_PRIVILEGED_RE = re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE)
COMPOSE_DB_PORT_RE = re.compile(r"['\"]?0\.0\.0\.0:(?:3306|5432|6379|27017):")


def scan_iac_file(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Scan Dockerfile, docker-compose, and GitHub Actions workflows for common misconfigurations."""
    rel = path.relative_to(target).as_posix()
    name = path.name.lower()
    is_dockerfile = name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")
    is_compose = name.startswith(("docker-compose", "compose.")) and path.suffix.lower() in {".yml", ".yaml"}
    is_gha = ".github/workflows/" in rel and path.suffix.lower() in {".yml", ".yaml"}
    if not (is_dockerfile or is_compose or is_gha):
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    lines = content.splitlines()
    findings: list[Finding] = []

    def _is_ignored(idx: int) -> bool:
        cur = lines[idx - 1]
        prev = lines[idx - 2] if idx >= 2 else ""
        return "vibecodesecurity-ignore" in cur or "vibecodesecurity-ignore" in prev

    if is_dockerfile:
        has_user = False
        user_is_root = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or _is_ignored(idx):
                continue
            upper = stripped.upper()
            if upper.startswith("FROM ") and ":LATEST" in upper:
                findings.append(
                    Finding(
                        rule_id="IAC-DOCKER-LATEST-TAG",
                        severity="LOW",
                        file=rel,
                        line=idx,
                        cwe="CWE-1104",
                        title="Dockerfile uses unpinned :latest base image tag",
                        message="Unpinned :latest tags can introduce breaking or malicious upstream changes.",
                        fix="Pin base images to a specific version or SHA256 digest.",
                        snippet=stripped[:180],
                        source="iac-docker",
                    )
                )
            elif upper.startswith("USER "):
                has_user = True
                target_user = stripped.split(None, 1)[1].strip().lower()
                user_is_root = target_user in {"root", "0"}
            if DOCKER_ENV_SECRET_RE.search(line) and not any(tok in upper for tok in ("EXAMPLE", "PLACEHOLDER", "YOUR_")):
                findings.append(
                    Finding(
                        rule_id="HARDCODED-SECRET",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-798",
                        title="Possible hardcoded secret in Dockerfile ENV/ARG",
                        message="Secrets baked into Dockerfile layers remain recoverable from the image history.",
                        fix="Pass secrets at runtime or use BuildKit --mount=type=secret.",
                        snippet=stripped.split("=", 1)[0][:60] + "=[REDACTED]",
                        source="iac-docker",
                    )
                )
            if DOCKER_CURL_PIPE_SH_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="IAC-DOCKER-CURL-PIPE-SH",
                        severity="MEDIUM",
                        file=rel,
                        line=idx,
                        cwe="CWE-829",
                        title="Dockerfile pipes remote script directly into shell",
                        message="Executing unverified remote scripts increases supply-chain compromise risk.",
                        fix="Download the artifact, verify its checksum/signature, then execute it.",
                        snippet=stripped[:180],
                        source="iac-docker",
                    )
                )
        if lines and (not has_user or user_is_root):
            findings.append(
                Finding(
                    rule_id="IAC-DOCKER-ROOT-USER",
                    severity="MEDIUM",
                    file=rel,
                    line=1,
                    cwe="CWE-250",
                    title="Dockerfile may run container process as root",
                    message="Running containers as root widens the blast radius of any RCE vulnerability.",
                    fix="Create a non-root user and add `USER appuser` before CMD/ENTRYPOINT.",
                    snippet="missing non-root USER directive",
                    source="iac-docker",
                )
            )

    elif is_compose:
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or _is_ignored(idx):
                continue
            if COMPOSE_PRIVILEGED_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="IAC-DOCKER-PRIVILEGED",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-250",
                        title="Container runs in privileged mode",
                        message="privileged: true grants near-host-level access to the container.",
                        fix="Remove privileged: true and grant only minimal Linux capabilities (cap_add).",
                        snippet=stripped[:180],
                        source="iac-compose",
                    )
                )
            if COMPOSE_DB_PORT_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="IAC-EXPOSED-DB-PORT",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-284",
                        title="Database/cache port bound to 0.0.0.0",
                        message="Exposing DB/Redis ports on all interfaces allows unintended network access.",
                        fix="Bind to 127.0.0.1:<port>:<port> or keep services on an internal Docker network.",
                        snippet=stripped[:180],
                        source="iac-compose",
                    )
                )

    elif is_gha:
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or _is_ignored(idx):
                continue
            if "pull_request_target" in stripped:
                findings.append(
                    Finding(
                        rule_id="CI-GHA-PR-TARGET",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-863",
                        title="GitHub Actions uses pull_request_target trigger",
                        message="pull_request_target runs with write tokens and secrets; checking out PR head code risks takeover.",
                        fix="Prefer pull_request unless you strictly need elevated context without checking out untrusted code.",
                        snippet=stripped[:180],
                        source="iac-gha",
                    )
                )
            if GHA_UNTRUSTED_EXPR_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="CI-GHA-SCRIPT-INJECTION",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-78",
                        title="Untrusted GitHub event expression interpolated in workflow",
                        message="Interpolating issue/PR titles or bodies directly in run: blocks enables shell command injection.",
                        fix="Pass untrusted values via `env:` and reference them as \"$VAR\" inside the script.",
                        snippet=stripped[:180],
                        source="iac-gha",
                    )
                )

    return findings
