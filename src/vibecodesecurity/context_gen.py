from __future__ import annotations

from pathlib import Path

from .models import ScanResult


def generate_context_draft(target: Path, result: ScanResult) -> Path:
    """Auto-draft .vibecodesecurity/context.draft.md from scan discoveries."""
    out_dir = target / ".vibecodesecurity"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "context.draft.md"

    ungated_mutations = [
        r for r in result.routes
        if r.is_mutation and r.has_auth_gate and not r.has_right_gate and not r.has_can_gate
    ]

    lines = [
        "# Project Security Context (Auto-Drafted by vibecodesecurity)",
        "",
        "> Review and refine this file (copy to `.vibecodesecurity/context.md`), then run an AI deep audit.",
        "",
        "## Detected Stack",
        f"- **Primary languages:** {', '.join(result.primary_languages) or 'unknown'}",
        f"- **Frameworks:** {', '.join(result.frameworks) or 'unknown'}",
        f"- **Multi-tenant signals:** {'YES' if result.has_multi_tenant else 'NO'} ({result.tenant_files_count} files)",
        f"- **AI / MCP signals:** {'YES' if result.has_ai_mcp else 'NO'}",
        f"- **Routes analyzed:** {len(result.routes)} ({len(ungated_mutations)} authenticated mutations without route-level `right:`/`can:`)",
        "",
        "## Security Invariants (Confirm or Edit)",
        "1. **Tenant Isolation:** Every read/write query on business tables must be scoped to the active tenant/workspace (`workspace_id` / `tenant_id`).",
        "2. **Role & Permission Parity:** Every secondary path (bulk, export, import, refresh, retry, webhook, job, clone) must enforce the same permission checks as the primary UI/API path.",
        "3. **State & Money Integrity:** Financial totals, discounts, refunds, and stock deductions must be recomputed server-side inside a DB transaction with locking and idempotency keys.",
        "4. **External Integrations:** Outbound requests must use allowlisted hosts, disable redirects, enforce timeouts/body caps, and never log credentials or PII.",
    ]

    if result.has_ai_mcp:
        lines.append("5. **AI / MCP Controls:** Untrusted user content must never bypass tool confirmations or execute privileged actions without explicit human approval.")

    if ungated_mutations:
        lines.extend(["", "## Routes to Double-Check (Authenticated Mutations Without Route Gate)"])
        for r in ungated_mutations[:25]:
            lines.append(f"- `{r.method} {r.path}` → `{r.handler}` (`{r.file}:{r.line}`)")
        if len(ungated_mutations) > 25:
            lines.append(f"- ... and {len(ungated_mutations) - 25} more")

    out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_file
