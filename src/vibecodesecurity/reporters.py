from __future__ import annotations

import json
from typing import Any

from .models import SEVERITY_ORDER, ScanResult

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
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


def render_markdown(result: ScanResult, lang: str = "vi") -> str:
    vi = lang == "vi"
    c = result.counts
    verdict_label = (
        {"PASS": "ĐẠT (PASS)", "WARN": "CẢNH BÁO (WARN)", "FAIL": "KHÔNG ĐẠT (FAIL)"}[result.verdict]
        if vi
        else result.verdict
    )

    lines = [
        f"# {'Báo cáo quét bảo mật vibecodesecurity' if vi else 'vibecodesecurity Security Scan Report'}",
        "",
        f"- **{'Phiên bản' if vi else 'Version'}:** `{result.version}`",
        f"- **{'Thư mục' if vi else 'Target'}:** `{result.target}`",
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

    sorted_findings = sorted(
        result.findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line),
    )

    if not sorted_findings:
        lines.append(
            "Không phát hiện điểm rủi ro tĩnh nào." if vi else "No static security findings detected."
        )
    else:
        lines.append(f"## {'Phát hiện' if vi else 'Findings'} ({len(sorted_findings)})")
        lines.append("")
        lines.append(
            "| Severity | Rule | Location | Summary | Fix |"
            if not vi
            else "| Mức | Loại | Vị trí | Mô tả | Cách sửa |"
        )
        lines.append("|---|---|---|---|---|")
        for f in sorted_findings:
            title = f.title.replace("|", "\\|")
            fix = f.fix.replace("|", "\\|")
            lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | {title} | {fix} |")

    lines.extend(
        [
            "",
            "---",
            "> Generated by `vibecodesecurity` (static pre-scan layer). Run the AI Deep Audit skill on the findings & route matrix for L1–L4 data-flow verification.",
            "",
        ]
    )
    return "\n".join(lines)
