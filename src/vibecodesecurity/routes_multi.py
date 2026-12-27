from __future__ import annotations

import re
from pathlib import Path

from .models import Finding, RouteEntry

# Next.js App Router: app/api/**/route.{ts,tsx,js,jsx}
NEXT_HANDLER_RE = re.compile(r"export\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\s*\(")
NEXT_AUTH_RE = re.compile(
    r"\b(?:auth\s*\(|getServerSession\b|getSession\b|currentUser\b|verifyToken\b|requireAuth\b|"
    r"requireUser\b|getAuth\b|supabase\.auth\.getUser\b|validateSession\b|checkAuth\b)"
)

# Express / Fastify: app.post('/path', handler) or router.delete('/path', mw, handler)
EXPRESS_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^;\n]+)"
)
EXPRESS_AUTH_RE = re.compile(
    r"\b(auth|requireAuth|isAuthenticated|verifyToken|authenticate|passport\.|protect|guard|session)\b",
    re.IGNORECASE,
)

# FastAPI / Flask: @app.post("/path") / @router.delete("/path")
PY_ROUTE_RE = re.compile(
    r"@(?:app|router|bp)\.(post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]"
)
PY_AUTH_RE = re.compile(
    r"(Depends\s*\(\s*(?:get_current_user|require_|auth|verify_)|@login_required|@jwt_required|permission_required)",
    re.IGNORECASE,
)

SKIP_AUTH_PATHS = re.compile(r"(login|logout|signin|signup|register|auth|webhook|callback|health|forgot|reset|otp)", re.IGNORECASE)


def analyze_multi_framework_routes(target: Path, files: list[Path]) -> tuple[list[RouteEntry], list[Finding]]:
    """Detect missing auth gates on Next.js App Router, Express/Fastify, and FastAPI/Flask mutations."""
    routes: list[RouteEntry] = []
    findings: list[Finding] = []

    for f in files:
        rel = f.relative_to(target).as_posix()
        if rel.startswith(("tests/", "docs/", "rules/", "scripts/")):
            continue
        ext = f.suffix.lower()
        if ext not in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".py"}:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()

        # 1. Next.js App Router API routes
        if ext in {".ts", ".tsx", ".js", ".jsx"} and re.search(r"(^|/)api/.+/route\.(ts|tsx|js|jsx)$", rel):
            if SKIP_AUTH_PATHS.search(rel):
                continue
            file_has_auth = bool(NEXT_AUTH_RE.search(text))
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = NEXT_HANDLER_RE.search(line)
                if m:
                    method = m.group(1).upper()
                    routes.append(
                        RouteEntry(
                            method=method,
                            path=rel,
                            handler=f"export {method}",
                            file=rel,
                            line=idx,
                            has_right_gate=file_has_auth,
                            has_can_gate=file_has_auth,
                            has_auth_gate=file_has_auth,
                            is_mutation=True,
                            raw_line=line.strip()[:180],
                        )
                    )
                    if not file_has_auth:
                        findings.append(
                            Finding(
                                rule_id="BROKEN-ACCESS-CONTROL",
                                severity="HIGH",
                                file=rel,
                                line=idx,
                                cwe="CWE-862",
                                title=f"Next.js API mutation {method} appears to lack auth check",
                                message=f"{rel} exports {method} without an obvious session/auth check (e.g. auth(), getServerSession()).",
                                fix="Verify caller session and tenant/resource ownership at the top of the route handler before mutating data.",
                                snippet=line.strip()[:180],
                                source="route-nextjs",
                            )
                        )

        # 2. Express / Fastify mutation routes
        elif ext in {".ts", ".js", ".mjs"} and ("express" in text.lower() or "router." in text or "app." in text):
            for idx, line in enumerate(lines, start=1):
                if line.strip().startswith(("//", "*")):
                    continue
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = EXPRESS_ROUTE_RE.search(line)
                if m:
                    method, route_path, args = m.group(1).upper(), m.group(2), m.group(3)
                    if SKIP_AUTH_PATHS.search(route_path):
                        continue
                    has_auth = bool(EXPRESS_AUTH_RE.search(args))
                    routes.append(
                        RouteEntry(
                            method=method,
                            path=route_path,
                            handler="express-handler",
                            file=rel,
                            line=idx,
                            has_right_gate=has_auth,
                            has_can_gate=has_auth,
                            has_auth_gate=has_auth,
                            is_mutation=True,
                            raw_line=line.strip()[:180],
                        )
                    )
                    if not has_auth:
                        findings.append(
                            Finding(
                                rule_id="AUTHZ-PATH-PARITY",
                                severity="MEDIUM",
                                file=rel,
                                line=idx,
                                cwe="CWE-862",
                                title=f"Express mutation missing auth middleware: {method} {route_path}",
                                message="Route handler does not include an auth middleware argument; verify global middleware covers this path.",
                                fix="Attach authentication and authorization middleware before the handler function.",
                                snippet=line.strip()[:180],
                                source="route-express",
                            )
                        )

        # 3. FastAPI / Flask mutation routes
        elif ext == ".py" and ("@app." in text or "@router." in text or "@bp." in text):
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = PY_ROUTE_RE.search(line)
                if m:
                    method, route_path = m.group(1).upper(), m.group(2)
                    if SKIP_AUTH_PATHS.search(route_path):
                        continue
                    ctx = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 6)])
                    has_auth = bool(PY_AUTH_RE.search(ctx))
                    routes.append(
                        RouteEntry(
                            method=method,
                            path=route_path,
                            handler="python-route",
                            file=rel,
                            line=idx,
                            has_right_gate=has_auth,
                            has_can_gate=has_auth,
                            has_auth_gate=has_auth,
                            is_mutation=True,
                            raw_line=line.strip()[:180],
                        )
                    )
                    if not has_auth:
                        findings.append(
                            Finding(
                                rule_id="AUTHZ-PATH-PARITY",
                                severity="MEDIUM",
                                file=rel,
                                line=idx,
                                cwe="CWE-862",
                                title=f"Python API mutation missing auth dependency: {method} {route_path}",
                                message="FastAPI/Flask mutation endpoint has no obvious auth decorator or Depends(get_current_user) nearby.",
                                fix="Add Depends(get_current_user) (FastAPI) or @login_required (Flask) and verify resource ownership.",
                                snippet=line.strip()[:180],
                                source="route-python",
                            )
                        )

    return routes, findings
