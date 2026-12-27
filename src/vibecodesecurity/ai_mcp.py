from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

MCP_TOOL_RE = re.compile(
    r"(?:server\.tool|registerTool|mcp\.tool|@mcp\.tool|addTool)\s*\(\s*['\"]([A-Za-z0-9_.:-]+)['\"]",
    re.IGNORECASE,
)

DANGEROUS_TOOL_RE = re.compile(
    r"(approve|delete|remove|destroy|drop|transfer|pay|refund|payout|wire|export|dump|"
    r"grant|revoke|role|permission|impersonate|exec|shell|send_email|send_message|post_comment)",
    re.IGNORECASE,
)

AI_SELF_CONFIRM_RE = re.compile(
    r"['\"]?(confirmed|approved|user_confirmed|human_approved|skip_confirm|auto_approve|force_delete)['\"]?"
    r"\s*[:=]\s*(?:z\.boolean|bool\b|true\b|{'type':\s*'boolean'|\"type\":\s*\"boolean\")",
    re.IGNORECASE,
)

SYSTEM_PROMPT_CONCAT_RE = re.compile(
    r"(?:role['\"]?\s*[:=]\s*['\"]system['\"]|system_prompt|systemPrompt)[^\n]{0,160}"
    r"(\$\{|\{\s*\$|\{\s*[a-zA-Z_]|f['\"][^'\"]*\{)",
    re.IGNORECASE,
)

AI_UNSAFE_FLAG_RE = re.compile(
    r"\b(?:trust_remote_code|allow_dangerous_deserialization|dangerouslySkipPermissions)\s*[:=]\s*(?:True|true)\b"
)

TENANT_BYPASS_SCOPE_RE = re.compile(r"withoutGlobalScopes?\s*\(")  # vibecodesecurity-ignore

NON_DB_FACADES = {
    "Cache", "Config", "Arr", "Str", "Session", "Storage", "Request", "Env",
    "Route", "Http", "Cookie", "Crypt", "Lang", "Trans", "View", "Response",
    "Redirect", "Event", "Queue", "Mail", "Notification", "Carbon", "Date",
    "File", "Artisan", "Validator", "Schema", "URL", "Hash", "Auth", "Gate",
    "Bus", "Process", "Redis", "Log", "App", "Blade", "Broadcast",
}
BG_TENANT_QUERY_RE = re.compile(
    r"(?:DB::table\s*\(\s*['\"]([a-z0-9_]+)['\"]|([A-Z][A-Za-z0-9_]+)::(?:query|all|get|where)\s*\()"
)
TENANT_FILTER_RE = re.compile(
    r"\b(workspace_id|tenant_id|organization_id|org_id|company_id|shop_id|Desk::system|forWorkspace|forTenant)\b"
)


def scan_ai_mcp_file(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Detect MCP excessive agency, AI self-confirmation, and prompt injection patterns."""
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")) or rel == "scripts/benchmark.py":
        return []
    if path.suffix.lower() not in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go", ".php"}:
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    lines = content.splitlines()

    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "*", "/*")):
            continue
        if "vibecodesecurity-ignore" in stripped or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
            continue

        # 1. MCP high-privilege tool without external confirmation review
        m_tool = MCP_TOOL_RE.search(line)
        if m_tool:
            tool_name = m_tool.group(1)
            if DANGEROUS_TOOL_RE.search(tool_name):
                ctx = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 15)])
                has_human_gate = bool(
                    re.search(r"(requireApproval|humanConfirm|confirmationToken|confirm_token|require_confirmation)", ctx, re.IGNORECASE)
                )
                if not has_human_gate:
                    findings.append(
                        Finding(
                            rule_id="EXCESSIVE-AGENCY",
                            severity="HIGH",
                            file=rel,
                            line=idx,
                            cwe="CWE-863",
                            title=f"High-privilege MCP tool '{tool_name}' may lack external human confirmation",
                            message=(
                                f"MCP tool '{tool_name}' performs a sensitive/destructive action. "
                                "Ensure execution requires out-of-band human approval (not controlled by the LLM)."
                            ),
                            fix="Require an out-of-band confirmation token / human-in-the-loop approval UI before executing this tool.",
                            snippet=stripped[:180],
                            source="ai-mcp",
                        )
                    )

        # 2. LLM-controllable confirmation parameter (e.g. confirmed: z.boolean())
        if AI_SELF_CONFIRM_RE.search(line):
            ctx_wide = "\n".join(lines[max(0, idx - 10) : min(len(lines), idx + 10)])
            if re.search(r"(tool|mcp|schema|parameters|inputSchema)", ctx_wide, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="EXCESSIVE-AGENCY",
                        severity="HIGH",
                        file=rel,
                        line=idx,
                        cwe="CWE-863",
                        title="AI tool schema exposes self-confirmation parameter",
                        message="Allowing an LLM to pass `confirmed`/`approved`/`auto_approve` lets prompt injection bypass approval gates.",
                        fix="Remove confirmation flags from the LLM tool schema and enforce approval outside the model.",
                        snippet=stripped[:180],
                        source="ai-mcp",
                    )
                )

        # 3. Direct interpolation into system prompt
        if SYSTEM_PROMPT_CONCAT_RE.search(line):
            findings.append(
                Finding(
                    rule_id="LLM-PROMPT-INJECTION",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-94",
                    title="Dynamic interpolation inside system prompt",
                    message="Interpolating external/DB text (notes, comments, tickets) into system prompts enables indirect prompt injection.",
                    fix="Keep system instructions static, place untrusted data in a delimited user/data message, and instruct the model to treat it as data only.",
                    snippet=stripped[:180],
                    source="ai-mcp",
                )
            )

        # 4. Dangerous AI/ML deserialization or remote code flags
        if AI_UNSAFE_FLAG_RE.search(line):
            findings.append(
                Finding(
                    rule_id="EXCESSIVE-AGENCY",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-502",
                    title="Unsafe AI/ML execution flag enabled",
                    message="Enabling trust_remote_code, allow_dangerous_deserialization, or dangerouslySkipPermissions can execute arbitrary code or bypass safety gates.",
                    fix="Disable these flags or isolate execution inside a strictly sandboxed environment.",
                    snippet=stripped[:180],
                    source="ai-mcp",
                )
            )

    return findings


def scan_tenant_cross_path(target: Path, path: Path, has_multi_tenant: bool, content: str | None = None) -> list[Finding]:
    """Flag withoutGlobalScope() and background jobs/exports/reports missing explicit tenant filters."""  # vibecodesecurity-ignore
    if not has_multi_tenant:
        return []
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")) or rel == "scripts/benchmark.py":
        return []
    if path.suffix.lower() not in {".php", ".ts", ".tsx", ".js", ".py", ".go"}:
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    lines = content.splitlines()
    is_bg_or_report = bool(
        re.search(r"(^|/)(Jobs|Console|Commands|Exports|Reports)/|(Export|Report|Cron|Worker)\.", rel)
    )
    file_has_tenant = bool(TENANT_FILTER_RE.search(content))
    findings: list[Finding] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "*", "/*")):
            continue
        if "vibecodesecurity-ignore" in stripped or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
            continue

        # 1. Explicit global scope bypass
        if TENANT_BYPASS_SCOPE_RE.search(line):
            findings.append(
                Finding(
                    rule_id="TENANT-ISOLATION",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-639",
                    title="Tenant global scope disabled (withoutGlobalScope)",  # vibecodesecurity-ignore
                    message="Disabling global scopes can leak data across tenants unless strictly scoped right after.",
                    fix="Manually apply where('tenant_id', $tenantId) / where('workspace_id', $workspaceId) or remove withoutGlobalScope().",  # vibecodesecurity-ignore
                    snippet=stripped[:180],
                    source="tenant-cross-path",
                )
            )

        # 2. Background job / report / export with DB queries and zero tenant context in file
        if is_bg_or_report and not file_has_tenant:
            m_bg = BG_TENANT_QUERY_RE.search(line)
            if m_bg:
                facade = m_bg.group(2)
                if facade and facade in NON_DB_FACADES:
                    continue
                is_console_cmd = bool(re.search(r"(?:^|/)Console/Commands/", rel))
                findings.append(
                    Finding(
                        rule_id="TENANT-ISOLATION",
                        severity="INFO" if is_console_cmd else "MEDIUM",
                        file=rel,
                        line=idx,
                        cwe="CWE-639",
                        title=(
                            "System Console command queries DB without tenant scope (verify intentional multi-tenant batch)"
                            if is_console_cmd
                            else "Background job/export/report queries DB without tenant scope in file"
                        ),
                        message=f"{rel} appears to be a background job, command, export, or report with no tenant/workspace filter detected.",
                        fix="Pass explicit tenant_id/workspace_id into the job/export and scope every query to it (or confirm it is an intentional system-wide sweep).",
                        snippet=stripped[:180],
                        source="tenant-cross-path",
                    )
                )
                # Only emit once per file to avoid spam
                break

    return findings
