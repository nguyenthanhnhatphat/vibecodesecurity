from __future__ import annotations

import json
from collections import Counter
from typing import Any

from .models import SEVERITY_ORDER, Finding, ScanResult

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SEV_ICON = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "⚪",
}


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_sarif(result: ScanResult) -> str:
    """Render SARIF v2.1.0 for GitHub Code Scanning / Security tab."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {"tags": ["security", f.cwe] if f.cwe else ["security"]},
            }
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title}. {f.message} Fix: {f.fix}"},
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vibecodesecurity",
                        "version": result.version,
                        "informationUri": "https://github.com/nguyenthanhnhatphat/vibecodesecurity",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _render_finding_block(index: int, f: Finding, vi: bool) -> list[str]:
    icon = SEV_ICON.get(f.severity, "⚪")
    cwe_tag = f" · `{f.cwe}`" if f.cwe else ""
    out = [
        f"### {icon} [{index}] {f.severity} — `{f.rule_id}` ({f.file}:{f.line})",
        "",
        f"- **{'Vị trí dòng code' if vi else 'Location'}:** `{f.file}:{f.line}`{cwe_tag} · source: `{f.source}` · fingerprint: `{f.fingerprint}`",
        f"- **{'Mô tả lỗi' if vi else 'Finding'}:** {f.title}",
        f"- **{'Chi tiết' if vi else 'Details'}:** {f.message}",
    ]
    if f.snippet:
        out.extend([
            f"- **{'Đoạn code bị phát hiện' if vi else 'Code snippet'}:**",
            "```text",
            f"{f.line:>5} | {f.snippet}",
            "```",
        ])
    out.extend([
        f"- **{'Cách khắc phục' if vi else 'Remediation'}:** {f.fix}",
        "",
    ])
    return out


def render_markdown(result: ScanResult, lang: str = "vi") -> str:
    vi = lang == "vi"
    c = result.counts
    verdict_label = (
        {"PASS": "ĐẠT (PASS)", "WARN": "CẢNH BÁO (WARN)", "FAIL": "KHÔNG ĐẠT (FAIL)"}[result.verdict]
        if vi
        else result.verdict
    )

    lines = [
        f"# {'Báo cáo kiểm tra bảo mật & lỗi code vibecodesecurity' if vi else 'vibecodesecurity Detailed Security & Bug Report'}",
        "",
        f"- **{'Phiên bản' if vi else 'Version'}:** `{result.version}`",
        f"- **{'Mục tiêu quét' if vi else 'Target'}:** `{result.target}`",
        f"- **Git:** `{result.git_branch}` @ `{result.git_commit}`",
        f"- **{'Thời gian quét' if vi else 'Duration'}:** `{result.duration_ms} ms`",
        f"- **{'Số file đã quét' if vi else 'Files scanned'}:** `{result.files_scanned}` ({'bỏ qua' if vi else 'skipped'}: `{result.files_skipped}`)",
        f"- **{'Ngôn ngữ chính' if vi else 'Primary languages'}:** `{', '.join(result.primary_languages) or 'none'}`",
        f"- **Framework:** `{', '.join(result.frameworks) or 'none'}`",
        f"- **Multi-tenant:** `{'YES' if result.has_multi_tenant else 'NO'}` ({result.tenant_files_count} files)",
        f"- **AI/MCP:** `{'YES' if result.has_ai_mcp else 'NO'}`",
        f"- **{'Rule tự động bỏ qua' if vi else 'Rules skipped'}:** `{', '.join(result.rules_skipped) or 'none'}`",
        f"- **Routes analyzed:** `{len(result.routes)}`",
        "",
        f"## {'KẾT LUẬN' if vi else 'VERDICT'}: **{verdict_label}**",
        "",
        f"| CRITICAL | HIGH | MEDIUM | LOW | INFO | {'Đã ẩn (baseline)' if vi else 'Suppressed'} |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} | {result.suppressed_count} |",
        "",
    ]

    # Summary by rule
    if result.findings:
        rule_counts = Counter((f.rule_id, f.severity) for f in result.findings).most_common()
        lines.extend([
            f"## {'Tóm tắt theo loại lỗ hổng / lỗi' if vi else 'Breakdown by Rule'}",
            "",
            "| Rule ID | Severity | Count |",
            "|---|---|---:|",
        ])
        for (rid, sev), cnt in rule_counts:
            lines.append(f"| `{rid}` | **{sev}** | {cnt} |")
        lines.append("")

    sorted_findings = sorted(
        result.findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line),
    )

    if not sorted_findings:
        lines.append(
            "Không phát hiện lỗ hổng bảo mật hay lỗi code tĩnh nào."
            if vi
            else "No static security vulnerabilities or code issues detected."
        )
    else:
        # Detailed blocks for CRITICAL, HIGH, and MEDIUM
        major = [f for f in sorted_findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
        minor = [f for f in sorted_findings if f.severity in {"LOW", "INFO"}]

        if major:
            lines.append(
                f"## {'Chi tiết phát hiện quan trọng' if vi else 'Detailed Findings (CRITICAL / HIGH / MEDIUM)'} ({len(major)})"
            )
            lines.append("")
            for i, f in enumerate(major, start=1):
                lines.extend(_render_finding_block(i, f, vi))

        if minor:
            lines.extend([
                f"## {'Các điểm hardening & lưu ý nhỏ' if vi else 'Hardening & Low/Info Findings'} ({len(minor)})",
                "",
                "| # | Severity | Rule | Location | Summary | Snippet | Fix |"
                if not vi
                else "| # | Mức | Loại | Vị trí | Mô tả | Dòng code | Cách sửa |",
                "|---:|---|---|---|---|---|---|",
            ])
            offset = len(major)
            for idx, f in enumerate(minor, start=offset + 1):
                title = f.title.replace("|", "\\|")
                fix = f.fix.replace("|", "\\|")
                snip = f.snippet.replace("|", "\\|").replace("`", "'")[:80]
                lines.append(
                    f"| {idx} | **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | {title} | `{snip}` | {fix} |"
                )
            lines.append("")

    # SCA summary if executed
    if result.sca_summary:
        lines.extend([
            f"## {'Kiểm tra thư viện (SCA)' if vi else 'Dependency Audit (SCA)'}",
            "",
            "```json",
            json.dumps(result.sca_summary, indent=2, ensure_ascii=False),
            "```",
            "",
        ])

    lines.extend([
        "---",
        "> Generated by `vibecodesecurity` v"
        + result.version
        + " (local static pre-scan). Run the AI Deep Audit skill (`skills/vibecodesecurity/SKILL.md`) for L1–L4 cross-file data-flow verification and regression tests.",
        "",
    ])
    return "\n".join(lines)
