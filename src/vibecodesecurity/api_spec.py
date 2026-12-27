"""Zero-dependency OpenAPI / Swagger spec scanner (OWASP API9: Improper Inventory Management)."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Finding

SPEC_NAME_RE = re.compile(r"^(?:openapi|swagger)(?:[-_.][a-z0-9]+)?\.(?:json|ya?ml)$", re.IGNORECASE)
SKIP_PUBLIC_PATH_RE = re.compile(r"(login|logout|signin|signup|register|auth|token|webhook|callback|health|forgot|reset|otp)", re.IGNORECASE)
MUTATION_METHODS = {"post", "put", "patch", "delete"}
YAML_HTTP_SERVER_RE = re.compile(r"^\s*-\s*url\s*:\s*['\"]?(http://(?!localhost|127\.0\.0\.1)[^\s'\"]+)", re.IGNORECASE)


def scan_api_spec(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Scan OpenAPI/Swagger specs for insecure HTTP servers and unauthenticated mutating operations."""
    if not SPEC_NAME_RE.match(path.name):
        return []
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")):
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    findings: list[Finding] = []
    ext = path.suffix.lower()

    if ext == ".json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, dict):
            return []
        if "openapi" not in data and "swagger" not in data:
            return []

        # 1. Plaintext HTTP server URLs
        for srv in data.get("servers", []) or []:
            if isinstance(srv, dict):
                url = str(srv.get("url", ""))
                if url.lower().startswith("http://") and not re.match(r"^http://(?:localhost|127\.0\.0\.1)\b", url, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="API-SPEC-HTTP-SERVER",
                            severity="MEDIUM",
                            file=rel,
                            line=1,
                            cwe="CWE-319",
                            title=f"OpenAPI spec exposes plaintext HTTP server URL: {url}",
                            message="Production API specs should advertise HTTPS endpoints only.",
                            fix="Change the server URL to https:// and remove staging/HTTP URLs from public specs.",
                            snippet=url[:180],
                            source="api-spec",
                        )
                    )

        # 2. Mutating operations lacking root or operation security scheme
        has_root_security = bool(data.get("security"))
        paths = data.get("paths", {}) or {}
        if isinstance(paths, dict):
            for route_path, methods in paths.items():
                if not isinstance(methods, dict) or SKIP_PUBLIC_PATH_RE.search(str(route_path)):
                    continue
                for method, op in methods.items():
                    ml = str(method).lower()
                    if ml not in MUTATION_METHODS or not isinstance(op, dict):
                        continue
                    op_sec = op.get("security")
                    # Explicit security: [] opts out of root security
                    unprotected = (op_sec == []) or (op_sec is None and not has_root_security)
                    if unprotected:
                        findings.append(
                            Finding(
                                rule_id="API-SPEC-NO-SECURITY",
                                severity="MEDIUM",
                                file=rel,
                                line=1,
                                cwe="CWE-862",
                                title=f"OpenAPI mutation lacks security scheme: {ml.upper()} {route_path}",
                                message="Mutating API operation has no authentication/security scheme declared in the OpenAPI spec.",
                                fix="Declare a security scheme (e.g. Bearer/OAuth2/APIKey) at root or operation level and enforce it on the server.",
                                snippet=f"{ml.upper()} {route_path}",
                                source="api-spec",
                            )
                        )
    else:
        # Lightweight YAML server URL check (zero-dependency)
        for idx, line in enumerate(content.splitlines(), start=1):
            m = YAML_HTTP_SERVER_RE.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="API-SPEC-HTTP-SERVER",
                        severity="MEDIUM",
                        file=rel,
                        line=idx,
                        cwe="CWE-319",
                        title=f"OpenAPI YAML exposes plaintext HTTP server URL: {m.group(1)}",
                        message="Production API specs should advertise HTTPS endpoints only.",
                        fix="Use https:// server URLs in OpenAPI specs.",
                        snippet=line.strip()[:180],
                        source="api-spec",
                    )
                )

    return findings
