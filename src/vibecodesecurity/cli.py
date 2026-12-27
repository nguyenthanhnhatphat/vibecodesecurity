from __future__ import annotations

import argparse
import shutil
import sys
import time
from datetime import date, datetime
from pathlib import Path

from . import __version__
from .ai_mcp import scan_ai_mcp_file, scan_tenant_cross_path
from .baseline import filter_findings, load_baseline, save_baseline
from .context_gen import generate_context_draft
from .mobile import scan_mobile_archive, scan_mobile_source
from .models import SEVERITY_ORDER, ScanResult
from .quality import scan_quality_bugs
from .reporters import render_json, render_markdown, render_sarif
from .routes_multi import analyze_multi_framework_routes
from .routes_php import analyze_laravel_routes
from .sca import run_local_sca
from .scanner import detect_stack, git_changed_files, git_info, iter_source_files
from .sinks import scan_file_sinks


def run_scan(
    target: Path,
    run_sca: bool = True,
    baseline_path: Path | None = None,
    write_context_draft: bool = True,
    scope: str = "all",
) -> ScanResult:
    started = time.perf_counter()
    target = target.resolve()
    if target.is_file() and target.suffix.lower() in {".apk", ".ipa"}:
        result = scan_mobile_archive(target)
        if baseline_path:
            suppressed_set = load_baseline(baseline_path)
            result.findings, result.suppressed_count = filter_findings(result.findings, suppressed_set)
        return result

    commit, branch = git_info(target)

    if scope in {"diff", "staged"} or scope.startswith("range:"):
        changed = git_changed_files(target, scope)
        if changed is not None:
            files, skipped = changed, 0
        else:
            files, skipped = iter_source_files(target)
    else:
        files, skipped = iter_source_files(target)

    lang_counts, primary, frameworks, tenant_files, has_ai = detect_stack(target, files)

    rules_skipped: list[str] = []
    if not has_ai:
        rules_skipped.extend(["LLM-PROMPT-INJECTION", "EXCESSIVE-AGENCY"])
    if tenant_files == 0:
        rules_skipped.append("TENANT-ISOLATION")

    findings = []
    for f in files:
        content: str | None = None
        if f.suffix.lower() in {".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".cs", ".kt", ".java", ".swift", ".dart", ".xml", ".plist", ".m", ".mm"}:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
        findings.extend(scan_file_sinks(target, f, content=content))
        findings.extend(scan_mobile_source(target, f, content=content))
        findings.extend(scan_quality_bugs(target, f, content=content))
        if has_ai:
            findings.extend(scan_ai_mcp_file(target, f, content=content))
        findings.extend(scan_tenant_cross_path(target, f, tenant_files > 0, content=content))

    routes = []
    if "laravel" in frameworks or any(
        f.relative_to(target).as_posix().startswith("routes/") for f in files
    ):
        php_routes, route_findings = analyze_laravel_routes(target, files)
        routes.extend(php_routes)
        findings.extend(route_findings)

    multi_routes, multi_findings = analyze_multi_framework_routes(target, files)
    routes.extend(multi_routes)
    findings.extend(multi_findings)

    sca_summary = {}
    if run_sca:
        sca_findings, sca_summary = run_local_sca(target)
        findings.extend(sca_findings)

    suppressed_count = 0
    if baseline_path:
        suppressed_set = load_baseline(baseline_path)
        findings, suppressed_count = filter_findings(findings, suppressed_set)

    # Deduplicate by fingerprint
    seen: set[str] = set()
    unique_findings = []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique_findings.append(f)

    result = ScanResult(
        target=str(target),
        version=__version__,
        date=date.today().isoformat(),
        git_commit=commit,
        git_branch=branch,
        files_scanned=len(files),
        files_skipped=skipped,
        language_counts=lang_counts,
        primary_languages=primary,
        frameworks=frameworks,
        has_multi_tenant=tenant_files > 0,
        tenant_files_count=tenant_files,
        has_ai_mcp=has_ai,
        rules_skipped=rules_skipped,
        findings=unique_findings,
        suppressed_count=suppressed_count,
        routes=routes,
        sca_summary=sca_summary,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )

    if write_context_draft:
        generate_context_draft(target, result)

    return result


def install_skill(tool: str) -> int:
    """Install vibecodesecurity skill + rule packs into AI coding agent directories."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    skill_src = repo_root / "skills" / "vibecodesecurity"
    rules_src = repo_root / "rules"
    if not skill_src.is_dir():
        print("Error: skill directory not found in package root.", file=sys.stderr)
        return 2

    home = Path.home()
    targets: dict[str, Path] = {
        "claude": home / ".claude" / "skills" / "vibecodesecurity",
        "antigravity": home / ".gemini" / "antigravity" / "skills" / "vibecodesecurity",
        "codex": home / ".codex" / "skills" / "vibecodesecurity",
    }
    selected = list(targets.keys()) if tool == "all" else [tool]
    for name in selected:
        dest = targets[name]
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(skill_src, dest)
        if rules_src.is_dir():
            shutil.copytree(rules_src, dest / "rules", dirs_exist_ok=True)
        print(f"Installed skill for {name}: {dest}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vibecodesecurity",
        description="Hybrid security scanner (fast deterministic pre-scanner + AI deep audit).",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Run fast static security scan")
    scan_p.add_argument("target", nargs="?", default=".", help="Path to repository to scan")
    scan_p.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    scan_p.add_argument("--lang", choices=["vi", "en"], default="vi")
    scan_p.add_argument("--out", help="Write report to a specific file path")
    scan_p.add_argument("--diff", action="store_true", help="Scan only uncommitted/untracked files")
    scan_p.add_argument("--staged", action="store_true", help="Scan only staged files (pre-commit)")
    scan_p.add_argument("--range", dest="git_range", help="Scan files changed in git range (e.g. main..HEAD)")
    scan_p.add_argument("--no-sca", action="store_true", help="Skip local composer/npm audit")
    scan_p.add_argument("--no-context", action="store_true", help="Do not auto-draft .vibecodesecurity/context.draft.md")
    scan_p.add_argument("--baseline", help="Suppress findings listed in baseline.json")
    scan_p.add_argument("--save-baseline", help="Save current findings as a baseline.json file")
    scan_p.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="high")
    scan_p.add_argument("--strict", action="store_true", help="Strict Blue Team mode (equivalent to --fail-on medium)")

    inst_p = sub.add_parser("install-skill", help="Install AI skill for Claude Code, Antigravity, or Codex")
    inst_p.add_argument("--tool", choices=["claude", "antigravity", "codex", "all"], default="all")

    sub.add_parser("version", help="Print version")

    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"vibecodesecurity {__version__}")
        return 0
    if args.command == "install-skill":
        return install_skill(args.tool)
    if args.command != "scan":
        parser.print_help()
        return 0

    target = Path(args.target)
    is_mobile_file = target.is_file() and target.suffix.lower() in {".apk", ".ipa"}
    if not (target.is_dir() or is_mobile_file):
        print(f"Error: directory or .apk/.ipa file not found: {target}", file=sys.stderr)
        return 2

    scope = "all"
    if args.staged:
        scope = "staged"
    elif args.diff:
        scope = "diff"
    elif args.git_range:
        scope = f"range:{args.git_range}"

    baseline_path = Path(args.baseline) if args.baseline else None
    result = run_scan(
        target=target,
        run_sca=not args.no_sca,
        baseline_path=baseline_path,
        write_context_draft=not args.no_context,
        scope=scope,
    )

    if args.save_baseline:
        save_baseline(Path(args.save_baseline), result.findings)

    if args.format == "json":
        rendered = render_json(result)
    elif args.format == "sarif":
        rendered = render_sarif(result)
    else:
        rendered = render_markdown(result, lang=args.lang)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Report saved to {out_path} ({result.verdict}, {len(result.findings)} findings, {result.duration_ms} ms)")
    else:
        stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
        ext = "md" if args.format == "md" else args.format
        default_dir = (target.parent if target.is_file() else target) / "vibecodesecurity-reports"
        default_dir.mkdir(parents=True, exist_ok=True)
        out_path = default_dir / f"scan-{stamp}.{ext}"
        out_path.write_text(rendered, encoding="utf-8")
        print(rendered)
        print(f"Saved: {out_path}", file=sys.stderr)

    if args.strict:
        args.fail_on = "medium"
    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on.upper()]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in result.findings):
        return 1
    return 0
