from __future__ import annotations

import re
from pathlib import Path

from .models import Finding, RouteEntry

ROUTE_DEF_RE = re.compile(
    r"Route::(get|post|put|patch|delete|any)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^;]+);"
)
HAS_RIGHT_RE = re.compile(r"middleware\([^)]*['\"]right:")
HAS_CAN_RE = re.compile(r"(?:->can\(|['\"]can:)")
HAS_AUTH_RE = re.compile(r"['\"]auth['\"]")
WITHOUT_SCOPED_RE = re.compile(r"withoutScopedBindings\s*\(")
CONTROLLER_AUTH_RE = re.compile(
    r"(?:\$desk->(?:need|can)\s*\(|abort_unless\s*\(|Gate::(?:authorize|denies|allows)|\$this->authorize\s*\()"
)


def _controller_has_auth(
    handler: str,
    files: list[Path],
    file_cache: dict[Path, str] | None,
) -> bool:
    m_ctrl = re.search(r"([A-Za-z0-9_]+Controller)::class", handler)
    if not m_ctrl:
        return False
    ctrl_file_name = f"{m_ctrl.group(1)}.php"
    for f in files:
        if f.name == ctrl_file_name:
            text = ""
            if file_cache is not None and f in file_cache:
                text = file_cache[f]
            else:
                try:
                    text = f.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    return False
            return bool(CONTROLLER_AUTH_RE.search(text))
    return False


def analyze_laravel_routes(
    target: Path,
    files: list[Path],
    file_cache: dict[Path, str] | None = None,
) -> tuple[list[RouteEntry], list[Finding]]:
    """Build a Route x Middleware x Auth Gate matrix from Laravel routes/*.php."""
    routes: list[RouteEntry] = []
    findings: list[Finding] = []

    route_files = [
        f for f in files
        if f.suffix.lower() == ".php" and f.relative_to(target).as_posix().startswith("routes/")
    ]
    for rf in route_files:
        rel = rf.relative_to(target).as_posix()
        if file_cache is not None and rf in file_cache:
            lines = file_cache[rf].splitlines()
        else:
            try:
                lines = rf.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

        # Track simple group middleware stack via brace depth
        stack: list[tuple[int, bool, bool]] = []  # (depth, has_auth, has_right_or_can)
        depth = 0
        for idx, line in enumerate(lines, start=1):
            is_group = "->group(" in line
            if is_group:
                g_auth = bool(HAS_AUTH_RE.search(line)) or ("EnterWorkspace" in line)
                g_perm = bool(HAS_RIGHT_RE.search(line) or HAS_CAN_RE.search(line))
                stack.append((depth + line.count("{") - line.count("}"), g_auth, g_perm))

            m = ROUTE_DEF_RE.search(line)
            if m:
                prev_line = lines[idx - 2] if idx >= 2 else ""
                if "vibecodesecurity-ignore" in line or "vibecodesecurity-ignore" in prev_line:
                    depth += line.count("{") - line.count("}")
                    while stack and depth < stack[-1][0]:
                        stack.pop()
                    continue
                method = m.group(1).upper()
                path = m.group(2)
                tail = m.group(3)
                # Inspect chained multi-line route definitions until ';'
                stmt_lines = [line]
                cur = idx
                while ";" not in stmt_lines[-1] and cur < len(lines) and len(stmt_lines) < 6:
                    stmt_lines.append(lines[cur])
                    cur += 1
                stmt = " ".join(stmt_lines)
                handler_match = re.search(r"([A-Za-z0-9_]+Controller::class\s*,\s*['\"][^'\"]+['\"]|[A-Za-z0-9_]+Controller::class|['\"][a-zA-Z0-9_]+['\"])", tail)
                handler = handler_match.group(1) if handler_match else "closure"
                has_right = bool(HAS_RIGHT_RE.search(stmt)) or any(p for _, _, p in stack)
                has_can = bool(HAS_CAN_RE.search(stmt))
                has_auth = bool(HAS_AUTH_RE.search(stmt)) or any(a for _, a, _ in stack)
                w_unscoped = bool(WITHOUT_SCOPED_RE.search(stmt))
                is_mutation = method in {"POST", "PUT", "PATCH", "DELETE"}

                entry = RouteEntry(
                    method=method,
                    path=path,
                    handler=handler,
                    file=rel,
                    line=idx,
                    has_right_gate=has_right,
                    has_can_gate=has_can,
                    has_auth_gate=has_auth,
                    without_scoped_bindings=w_unscoped,
                    is_mutation=is_mutation,
                    raw_line=line.strip()[:220],
                )
                routes.append(entry)

                # Flag high-signal AuthZ path parity candidates inside workspace/auth groups
                if is_mutation and has_auth and not has_right and not has_can:
                    # Only flag resource-style mutations (skip login/logout/account/invite/personal/notices)
                    if not re.search(r"(login|logout|password|two-step|invite|personal|notices|read|typing|live|told|abort)", path, re.IGNORECASE):
                        if any(k in path for k in ("/orders", "/customers", "/products", "/bulk", "/parcel", "/returns", "/payments", "/statements", "/docs", "/debts", "/imports", "/export", "/restore", "/clone", "/copy", "/duplicate", "/impersonate", "/grant", "/revoke", "/approve")):
                            ctrl_guarded = _controller_has_auth(handler, files, file_cache)
                            findings.append(
                                Finding(
                                    rule_id="AUTHZ-PATH-PARITY",
                                    severity="LOW" if ctrl_guarded else "MEDIUM",
                                    file=rel,
                                    line=idx,
                                    cwe="CWE-862",
                                    title=(
                                        f"Mutation route relies on controller/service auth check: {method} {path}"
                                        if ctrl_guarded
                                        else f"Mutation route missing route-level permission gate: {method} {path}"
                                    ),
                                    message=(
                                        f"Route {method} {path} ({handler}) has no right:/can: middleware, though controller contains auth/permission checks. Confirm EVERY branch is guarded."
                                        if ctrl_guarded
                                        else (
                                            f"Route {method} {path} ({handler}) is inside an authenticated group "
                                            "without right:/can: middleware. Verify controller/service enforces permissions on EVERY branch."
                                        )
                                    ),
                                    fix="Add right:<perm> or can:<ability> middleware, or verify every action branch checks permissions inside a locked transaction.",
                                    snippet=line.strip()[:180],
                                    source="route-matrix",
                                )
                            )

                if w_unscoped:
                    findings.append(
                        Finding(
                            rule_id="TENANT-ISOLATION",
                            severity="INFO",
                            file=rel,
                            line=idx,
                            cwe="CWE-639",
                            title=f"Route disables scoped bindings: {method} {path}",
                            message="Verify every route parameter is explicitly scoped to the current workspace/tenant in the controller.",
                            fix="Explicitly filter child queries by workspace_id and parent_id when withoutScopedBindings() is used.",
                            snippet=line.strip()[:180],
                            source="route-matrix",
                        )
                    )

            depth += line.count("{") - line.count("}")
            while stack and depth < stack[-1][0]:
                stack.pop()

    return routes, findings
