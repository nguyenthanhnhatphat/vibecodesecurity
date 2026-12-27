from __future__ import annotations

import html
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


def render_compact(result: ScanResult) -> str:
    """Render one line per finding for pre-commit hooks and IDE output."""
    sorted_findings = sorted(
        result.findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line),
    )
    lines = [
        f"{f.file}:{f.line}: [{f.severity}] {f.rule_id}: {f.title}"
        for f in sorted_findings
    ]
    c = result.counts
    lines.append(
        f"vibecodesecurity {result.version} | {result.verdict} | "
        f"C:{c['critical']} H:{c['high']} M:{c['medium']} L:{c['low']} I:{c['info']} | "
        f"{result.files_scanned} files in {result.duration_ms}ms"
    )
    return "\n".join(lines) + "\n"


def render_html(result: ScanResult, lang: str = "vi") -> str:
    """Render a self-contained HTML security report with severity filtering and search."""
    vi = lang == "vi"
    c = result.counts
    esc = html.escape
    sorted_findings = sorted(
        result.findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line),
    )

    verdict_colors = {"PASS": "#16a34a", "WARN": "#d97706", "FAIL": "#dc2626"}
    v_color = verdict_colors.get(result.verdict, "#475569")

    cards_html = []
    for idx, f in enumerate(sorted_findings, start=1):
        sev_lower = f.severity.lower()
        snip_block = (
            f'<pre class="snippet"><code>{esc(f"{f.line:>5} | {f.snippet}")}</code></pre>'
            if f.snippet
            else ""
        )
        cwe_badge = f'<span class="badge cwe">{esc(f.cwe)}</span>' if f.cwe else ""
        cards_html.append(
            f'<article class="finding sev-{sev_lower}" data-sev="{esc(f.severity)}" '
            f'data-search="{esc((f.rule_id + " " + f.file + " " + f.title + " " + f.message).lower())}">'
            f'<div class="finding-head">'
            f'<span class="badge sev-badge-{sev_lower}">{esc(f.severity)}</span>'
            f'<strong>#{idx} · {esc(f.rule_id)}</strong>'
            f'{cwe_badge}'
            f'<span class="loc">{esc(f.file)}:{f.line}</span>'
            f'</div>'
            f'<h3>{esc(f.title)}</h3>'
            f'<p>{esc(f.message)}</p>'
            f'{snip_block}'
            f'<p class="fix"><b>{"Cách sửa" if vi else "Fix"}:</b> {esc(f.fix)}</p>'
            f'</article>'
        )

    findings_body = (
        "\n".join(cards_html)
        if cards_html
        else f'<div class="empty">{"Không phát hiện lỗ hổng bảo mật hay lỗi code tĩnh nào." if vi else "No static security vulnerabilities or code issues detected."}</div>'
    )

    title_text = "Báo cáo bảo mật vibecodesecurity" if vi else "vibecodesecurity Security Report"
    return f"""<!doctype html>
<html lang="{esc(lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title_text)} — v{esc(result.version)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:1100px; margin:0 auto; padding:24px; }}
  header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; }}
  header h1 {{ margin:0; font-size:1.4rem; }}
  .meta {{ color:var(--muted); font-size:0.9rem; margin-top:6px; }}
  .verdict {{ padding:8px 16px; border-radius:999px; font-weight:700; background:{v_color}; color:#fff; }}
  .stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; margin:20px 0; }}
  .stat {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; text-align:center; cursor:pointer; }}
  .stat .num {{ font-size:1.6rem; font-weight:700; }}
  .stat .lbl {{ color:var(--muted); font-size:0.8rem; text-transform:uppercase; }}
  .controls {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px; }}
  .controls input, .controls select {{ background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:0.95rem; }}
  .controls input {{ flex:1; min-width:220px; }}
  .finding {{ background:var(--card); border:1px solid var(--border); border-left:4px solid #64748b; border-radius:10px; padding:14px 16px; margin-bottom:12px; }}
  .finding.sev-critical {{ border-left-color:#ef4444; }}
  .finding.sev-high {{ border-left-color:#f97316; }}
  .finding.sev-medium {{ border-left-color:#eab308; }}
  .finding.sev-low {{ border-left-color:#3b82f6; }}
  .finding-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; font-size:0.9rem; }}
  .loc {{ margin-left:auto; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; color:var(--muted); font-size:0.85rem; }}
  .badge {{ padding:2px 8px; border-radius:6px; font-size:0.75rem; font-weight:700; }}
  .sev-badge-critical {{ background:#7f1d1d; color:#fecaca; }}
  .sev-badge-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-badge-medium {{ background:#713f12; color:#fef08a; }}
  .sev-badge-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .sev-badge-info {{ background:#334155; color:#e2e8f0; }}
  .cwe {{ background:#0f172a; color:#93c5fd; border:1px solid var(--border); }}
  .finding h3 {{ margin:8px 0 4px; font-size:1rem; }}
  .finding p {{ margin:4px 0; font-size:0.92rem; color:#cbd5e1; }}
  .snippet {{ background:#0b1120; border:1px solid var(--border); border-radius:8px; padding:10px; overflow-x:auto; font-size:0.82rem; margin:8px 0; }}
  .fix {{ color:#86efac !important; }}
  .empty {{ background:var(--card); border:1px solid #16a34a; border-radius:10px; padding:24px; text-align:center; color:#86efac; font-weight:600; }}
  footer {{ margin-top:24px; color:var(--muted); font-size:0.82rem; text-align:center; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>{esc(title_text)}</h1>
      <div class="meta">v{esc(result.version)} · {esc(result.target)} · git {esc(result.git_branch)}@{esc(result.git_commit)} · {result.files_scanned} files · {result.duration_ms} ms</div>
    </div>
    <div class="verdict">{esc(result.verdict)}</div>
  </header>
  <section class="stats">
    <div class="stat" onclick="setSev('ALL')"><div class="num">{len(sorted_findings)}</div><div class="lbl">{"Tổng" if vi else "Total"}</div></div>
    <div class="stat" onclick="setSev('CRITICAL')"><div class="num" style="color:#ef4444">{c['critical']}</div><div class="lbl">Critical</div></div>
    <div class="stat" onclick="setSev('HIGH')"><div class="num" style="color:#f97316">{c['high']}</div><div class="lbl">High</div></div>
    <div class="stat" onclick="setSev('MEDIUM')"><div class="num" style="color:#eab308">{c['medium']}</div><div class="lbl">Medium</div></div>
    <div class="stat" onclick="setSev('LOW')"><div class="num" style="color:#3b82f6">{c['low']}</div><div class="lbl">Low</div></div>
    <div class="stat" onclick="setSev('INFO')"><div class="num" style="color:#94a3b8">{c['info']}</div><div class="lbl">Info</div></div>
  </section>
  <div class="controls">
    <input id="q" type="search" placeholder="{"Tìm theo rule, file hoặc nội dung..." if vi else "Search by rule, file, or message..."}" oninput="filterList()">
    <select id="sev" onchange="filterList()">
      <option value="ALL">{"Tất cả mức độ" if vi else "All severities"}</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
      <option value="INFO">INFO</option>
    </select>
  </div>
  <main id="list">{findings_body}</main>
  <footer>Generated locally by vibecodesecurity v{esc(result.version)} (0 tokens sent externally).</footer>
</div>
<script>
function setSev(v){{document.getElementById('sev').value=v;filterList();}}
function filterList(){{
  const q=document.getElementById('q').value.trim().toLowerCase();
  const s=document.getElementById('sev').value;
  document.querySelectorAll('.finding').forEach(el=>{{
    const okSev=(s==='ALL'||el.dataset.sev===s);
    const okQ=(!q||el.dataset.search.includes(q));
    el.style.display=(okSev&&okQ)?'':'none';
  }});
}}
</script>
</body>
</html>
"""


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
