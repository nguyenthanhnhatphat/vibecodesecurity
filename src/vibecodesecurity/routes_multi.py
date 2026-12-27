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

# Next.js Server Actions: files starting with 'use server'
USE_SERVER_RE = re.compile(r"^\s*['\"]use server['\"]\s*;?", re.MULTILINE)
SERVER_ACTION_FN_RE = re.compile(r"export\s+async\s+function\s+([A-Za-z0-9_]+)\s*\(")

# Nuxt server routes: server/api/**/*.{ts,js}
NUXT_HANDLER_RE = re.compile(r"defineEventHandler\s*\(")
NUXT_AUTH_RE = re.compile(r"\b(?:requireUserSession|getUserSession|verifyToken|requireAuth|checkAuth|getServerSession)\b")

# Spring Boot (Java)
SPRING_ROUTE_RE = re.compile(r"@(?:Post|Put|Patch|Delete)Mapping(?:\s*\(\s*['\"]?([^'\")]*)['\"]?\s*\))?")
SPRING_AUTH_RE = re.compile(r"@(?:PreAuthorize|Secured|RolesAllowed)\b")

# Ruby on Rails controllers
RAILS_ACTION_RE = re.compile(r"^\s*def\s+(create|update|destroy)\b")
RAILS_AUTH_RE = re.compile(r"\b(?:before_action\s+:authenticate_|authorize!|authorize\s+@|policy_scope|current_user)\b")

# Go (Gin / Echo / Fiber / Chi)
GO_ROUTE_RE = re.compile(r"\b(?:r|router|e|app|g|api)\.(POST|PUT|PATCH|DELETE|Post|Put|Patch|Delete)\s*\(\s*\"([^\"]+)\"\s*,\s*([^)\n]+)")
GO_AUTH_RE = re.compile(r"\b(auth|jwt|require|middleware|guard|session|protected)\b", re.IGNORECASE)

# Django / DRF
DJANGO_VIEW_RE = re.compile(r"@api_view\s*\(\s*\[[^\]]*['\"](?:POST|PUT|PATCH|DELETE)['\"]", re.IGNORECASE)
DJANGO_AUTH_RE = re.compile(r"(?:permission_classes|@permission_classes|@login_required|@permission_required)")

SKIP_AUTH_PATHS = re.compile(r"(login|logout|signin|signup|register|auth|webhook|callback|health|forgot|reset|otp)", re.IGNORECASE)


def analyze_multi_framework_routes(
    target: Path,
    files: list[Path],
    file_cache: dict[Path, str] | None = None,
) -> tuple[list[RouteEntry], list[Finding]]:
    """Detect missing auth gates on Next.js App Router, Server Actions, Express/Fastify, and FastAPI/Flask mutations."""
    routes: list[RouteEntry] = []
    findings: list[Finding] = []

    for f in files:
        rel = f.relative_to(target).as_posix()
        if rel.startswith(("tests/", "docs/", "rules/", "scripts/")):
            continue
        ext = f.suffix.lower()
        if ext not in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".java", ".rb", ".go"}:
            continue
        if file_cache is not None and f in file_cache:
            text = file_cache[f]
        else:
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
        lines = text.splitlines()

        # 0. Next.js Server Actions ('use server')
        if ext in {".ts", ".tsx", ".js", ".jsx"} and USE_SERVER_RE.search(text[:200]) and not SKIP_AUTH_PATHS.search(rel):
            file_has_auth = bool(NEXT_AUTH_RE.search(text))
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = SERVER_ACTION_FN_RE.search(line)
                if m:
                    fn_name = m.group(1)
                    if SKIP_AUTH_PATHS.search(fn_name):
                        continue
                    routes.append(
                        RouteEntry(
                            method="ACTION",
                            path=f"{rel}#{fn_name}",
                            handler=fn_name,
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
                                title=f"Next.js Server Action '{fn_name}' appears to lack auth check",
                                message=f"Server Action '{fn_name}' in {rel} is publicly callable over HTTP without an obvious session/auth check.",
                                fix="Call auth()/getServerSession() and verify tenant/resource ownership at the start of every Server Action.",
                                snippet=line.strip()[:180],
                                source="route-nextjs-action",
                            )
                        )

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

        # 3. FastAPI / Flask / Django mutation routes
        elif ext == ".py" and ("@app." in text or "@router." in text or "@bp." in text or "@api_view" in text):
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
            # Django DRF @api_view(["POST"...])  # vibecodesecurity-ignore
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                if DJANGO_VIEW_RE.search(line):
                    ctx = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 8)])
                    if not DJANGO_AUTH_RE.search(ctx):
                        findings.append(
                            Finding(
                                rule_id="AUTHZ-PATH-PARITY",
                                severity="MEDIUM",
                                file=rel,
                                line=idx,
                                cwe="CWE-862",
                                title="Django/DRF mutation view missing explicit permission_classes",
                                message="@api_view mutation endpoint has no visible @permission_classes or @login_required decorator nearby.",  # vibecodesecurity-ignore
                                fix="Add @permission_classes([IsAuthenticated, ...]) and verify object/tenant ownership.",
                                snippet=line.strip()[:180],
                                source="route-django",
                            )
                        )

        # 4. Nuxt server/api routes
        if ext in {".ts", ".js", ".mjs"} and re.search(r"(^|/)server/api/", rel) and not SKIP_AUTH_PATHS.search(rel):
            if NUXT_HANDLER_RE.search(text) and not NUXT_AUTH_RE.search(text):
                if re.search(r"\.(post|put|patch|delete)\.", rel, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="BROKEN-ACCESS-CONTROL",
                            severity="HIGH",
                            file=rel,
                            line=1,
                            cwe="CWE-862",
                            title="Nuxt server API mutation appears to lack auth check",
                            message=f"{rel} exports a mutating Nuxt event handler without requireUserSession/getUserSession.",
                            fix="Call requireUserSession(event) and verify tenant/resource ownership before mutating data.",
                            snippet=rel[:180],
                            source="route-nuxt",
                        )
                    )

        # 5. Spring Boot (Java) controllers
        elif ext == ".java" and "Mapping" in text:
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = SPRING_ROUTE_RE.search(line)
                if m:
                    route_path = m.group(1) or "/"
                    if SKIP_AUTH_PATHS.search(route_path):
                        continue
                    ctx = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 3)])
                    has_auth = bool(SPRING_AUTH_RE.search(ctx)) or bool(SPRING_AUTH_RE.search(text[:800]))
                    routes.append(
                        RouteEntry(
                            method="MUTATION",
                            path=route_path,
                            handler="spring-controller",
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
                                title=f"Spring Boot mutation missing method-level auth annotation: {route_path}",
                                message="Controller mutation has no @PreAuthorize/@Secured/@RolesAllowed nearby; verify SecurityFilterChain covers it.",
                                fix="Add @PreAuthorize(\"hasRole(...)\") or explicit resource-ownership verification.",
                                snippet=line.strip()[:180],
                                source="route-spring",
                            )
                        )

        # 6. Ruby on Rails controllers
        elif ext == ".rb" and ("Controller" in text or "controllers/" in rel):
            has_auth = bool(RAILS_AUTH_RE.search(text))
            for idx, line in enumerate(lines, start=1):
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = RAILS_ACTION_RE.search(line)
                if m:
                    action = m.group(1)
                    routes.append(
                        RouteEntry(
                            method="MUTATION",
                            path=f"{rel}#{action}",
                            handler=action,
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
                                title=f"Rails controller action '{action}' missing auth/authorization check",
                                message=f"{rel} defines mutating action '{action}' without before_action :authenticate_* or authorize.",
                                fix="Add before_action :authenticate_user! and Pundit/CanCanCan authorization scoped to the tenant.",
                                snippet=line.strip()[:180],
                                source="route-rails",
                            )
                        )

        # 7. Go (Gin / Echo / Fiber / Chi)
        elif ext == ".go":
            for idx, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if "vibecodesecurity-ignore" in line or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
                    continue
                m = GO_ROUTE_RE.search(line)
                if m:
                    method, route_path, args = m.group(1).upper(), m.group(2), m.group(3)
                    if SKIP_AUTH_PATHS.search(route_path):
                        continue
                    has_auth = bool(GO_AUTH_RE.search(args))
                    routes.append(
                        RouteEntry(
                            method=method,
                            path=route_path,
                            handler="go-handler",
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
                                title=f"Go API mutation missing inline auth middleware: {method} {route_path}",
                                message="Route handler registration has no visible auth middleware; verify group middleware covers it.",
                                fix="Attach auth/RBAC middleware to the route or router group before handling mutations.",
                                snippet=line.strip()[:180],
                                source="route-go",
                            )
                        )

    return routes, findings
