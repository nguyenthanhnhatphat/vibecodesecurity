from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import date, datetime
from pathlib import Path

from . import __version__
from .ai_mcp import scan_ai_mcp_file, scan_tenant_cross_path
from .api_spec import scan_api_spec
from .ast_python import scan_python_ast
from .autofix import plan_and_apply_fixes
from .baseline import filter_findings, load_baseline, save_baseline
from .config import load_config
from .context_gen import generate_context_draft
from .dashboard import serve_report_dashboard
from .iac import scan_iac_file
from .malware import scan_malware_file, scan_vscode_tasks
from .mcp_server import serve_mcp
from .mobile import scan_mobile_archive, scan_mobile_source
from .models import SEVERITY_ORDER, ScanResult
from .orchestrator import run_semgrep, run_trivy
from .private_rules import load_private_rules, scan_private_rules
from .quality import scan_quality_bugs
from .reporters import render_compact, render_html, render_json, render_markdown, render_sarif
from .routes_multi import analyze_multi_framework_routes
from .routes_php import analyze_laravel_routes
from .sca import run_local_sca
from .scanner import detect_stack, git_changed_files, git_info, iter_source_files
from .sinks import scan_file_sinks
from .url_check import check_live_url, format_url_check
from .web_hardening import scan_web_hardening

READ_EXTS = {
    ".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".cs",
    ".kt", ".java", ".swift", ".dart", ".xml", ".plist", ".m", ".mm", ".yml", ".yaml",
    ".gradle", ".kts", ".html", ".vue", ".svelte", ".json", ".toml", ".conf",
    ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb",
}
SPECIAL_READ_NAMES = {"dockerfile", "nginx.conf", "vercel.json", "netlify.toml", "_headers", ".htaccess", "caddyfile"}


def run_scan(
    target: Path,
    run_sca: bool = True,
    baseline_path: Path | None = None,
    write_context_draft: bool = True,
    scope: str = "all",
    private_rules_path: Path | None = None,
    with_semgrep: bool = False,
    with_trivy: bool = False,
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
    cfg = load_config(target)

    if scope in {"diff", "staged"} or scope.startswith("range:"):
        changed = git_changed_files(target, scope)
        if changed is not None:
            files, skipped = changed, 0
        else:
            files, skipped = iter_source_files(target)
    else:
        files, skipped = iter_source_files(target)

    if cfg.ignore_paths:
        kept_files: list[Path] = []
        for f in files:
            rel_posix = f.relative_to(target).as_posix()
            if cfg.is_ignored_path(rel_posix):
                skipped += 1
            else:
                kept_files.append(f)
        files = kept_files

    lang_counts, primary, frameworks, tenant_files, has_ai = detect_stack(target, files)

    rules_skipped: list[str] = []
    if not has_ai:
        rules_skipped.extend(["LLM-PROMPT-INJECTION", "EXCESSIVE-AGENCY"])
    if tenant_files == 0:
        rules_skipped.append("TENANT-ISOLATION")
    if cfg.disabled_rules:
        rules_skipped.extend(sorted(cfg.disabled_rules))

    file_cache: dict[Path, str] = {}
    pr_path = private_rules_path or (target / ".vibecodesecurity" / "private-rules.json")
    private_rules = load_private_rules(pr_path)
    findings = []
    for f in files:
        content: str | None = None
        name_lower = f.name.lower()
        is_special = (
            name_lower in SPECIAL_READ_NAMES
            or name_lower.startswith("dockerfile.")
            or name_lower.endswith(".dockerfile")
        )
        if f.suffix.lower() in READ_EXTS or is_special:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                file_cache[f] = content
            except OSError:
                continue
        findings.extend(scan_file_sinks(target, f, content=content))
        findings.extend(scan_python_ast(target, f, content=content))
        findings.extend(scan_iac_file(target, f, content=content))
        findings.extend(scan_mobile_source(target, f, content=content))
        findings.extend(scan_web_hardening(target, f, content=content, extra_sanitizers=cfg.sanitizers))
        findings.extend(scan_api_spec(target, f, content=content))
        findings.extend(scan_malware_file(target, f, content=content))
        findings.extend(scan_quality_bugs(target, f, content=content))
        if private_rules:
            findings.extend(scan_private_rules(target, f, private_rules, content=content))
        if has_ai:
            findings.extend(scan_ai_mcp_file(target, f, content=content))
        findings.extend(scan_tenant_cross_path(target, f, tenant_files > 0, content=content))

    routes = []
    findings.extend(scan_vscode_tasks(target))
    if "laravel" in frameworks or any(
        f.relative_to(target).as_posix().startswith("routes/") for f in files
    ):
        php_routes, route_findings = analyze_laravel_routes(target, files, file_cache=file_cache)
        routes.extend(php_routes)
        findings.extend(route_findings)

    multi_routes, multi_findings = analyze_multi_framework_routes(target, files, file_cache=file_cache)
    routes.extend(multi_routes)
    findings.extend(multi_findings)

    sca_summary = {}
    if run_sca:
        sca_findings, sca_summary = run_local_sca(target)
        findings.extend(sca_findings)

    if with_semgrep:
        sg_findings, sg_info = run_semgrep(target)
        findings.extend(sg_findings)
        sca_summary["semgrep"] = sg_info

    if with_trivy:
        tv_findings, tv_info = run_trivy(target)
        findings.extend(tv_findings)
        sca_summary["trivy"] = tv_info

    if cfg.disabled_rules:
        findings = [f for f in findings if f.rule_id.upper() not in cfg.disabled_rules]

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


def init_project(target: Path, yes: bool = False) -> int:
    """Interactively configure .vibecodesecurity.json, optional baseline, and AI skill."""
    target = target.resolve()
    if not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2

    cfg_path = target / ".vibecodesecurity.json"
    fail_on = "high"
    ignore_paths = ["tests", "docs"]
    disabled_rules: list[str] = []
    create_baseline = False
    install_skills = False

    if not yes and sys.stdin.isatty():
        print("vibecodesecurity interactive setup")
        print(f"Target: {target}")
        raw_fail = input("Fail CI on severity [critical/high/medium/low/none] (default: high): ").strip().lower()
        if raw_fail in {"critical", "high", "medium", "low", "none"}:
            fail_on = raw_fail
        raw_ignore = input("Comma-separated paths to ignore (default: tests,docs): ").strip()
        if raw_ignore:
            ignore_paths = [p.strip() for p in raw_ignore.split(",") if p.strip()]
        raw_disabled = input("Comma-separated rule IDs to disable (optional): ").strip()
        if raw_disabled:
            disabled_rules = [r.strip().upper() for r in raw_disabled.split(",") if r.strip()]
        create_baseline = input("Generate initial baseline (.vibecodesecurity/baseline.json)? [y/N]: ").strip().lower() == "y"
        install_skills = input("Install AI skill for Claude/Antigravity/Codex? [y/N]: ").strip().lower() == "y"

    payload = {
        "fail_on": fail_on,
        "ignore_paths": ignore_paths,
        "disabled_rules": disabled_rules,
    }
    cfg_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote config: {cfg_path}")

    if create_baseline:
        res = run_scan(target, run_sca=False, write_context_draft=True)
        bl_path = target / ".vibecodesecurity" / "baseline.json"
        save_baseline(bl_path, res.findings, expire_days=90)
        print(f"Saved baseline ({len(res.findings)} findings, expires in 90 days): {bl_path}")

    if install_skills:
        install_skill("all")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vibecodesecurity",
        description="Hybrid security scanner (fast deterministic pre-scanner + AI deep audit).",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Run fast static security scan")
    scan_p.add_argument("target", nargs="?", default=".", help="Path to repository to scan")
    scan_p.add_argument("--format", choices=["md", "json", "sarif", "compact", "html"], default="md")
    scan_p.add_argument("--lang", choices=["vi", "en"], default="vi")
    scan_p.add_argument("--out", help="Write report to a specific file path")
    scan_p.add_argument("--diff", action="store_true", help="Scan only uncommitted/untracked files")
    scan_p.add_argument("--staged", action="store_true", help="Scan only staged files (pre-commit)")
    scan_p.add_argument("--range", dest="git_range", help="Scan files changed in git range (e.g. main..HEAD)")
    scan_p.add_argument("--no-sca", action="store_true", help="Skip local composer/npm audit")
    scan_p.add_argument("--with-semgrep", action="store_true", help="Run local Semgrep CLI if installed")
    scan_p.add_argument("--with-trivy", action="store_true", help="Run local Trivy CLI if installed")
    scan_p.add_argument("--no-context", action="store_true", help="Do not auto-draft .vibecodesecurity/context.draft.md")
    scan_p.add_argument("--baseline", help="Suppress findings listed in baseline.json")
    scan_p.add_argument("--save-baseline", help="Save current findings as a baseline.json file")
    scan_p.add_argument("--baseline-expire-days", type=int, default=None, help="Set expiry days when saving baseline")
    scan_p.add_argument("--private-rules", help="Path to private local rule pack JSON (default: .vibecodesecurity/private-rules.json)")
    scan_p.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default=None)
    scan_p.add_argument("--strict", action="store_true", help="Strict Blue Team mode (equivalent to --fail-on medium)")

    inst_p = sub.add_parser("install-skill", help="Install AI skill for Claude Code, Antigravity, or Codex")
    inst_p.add_argument("--tool", choices=["claude", "antigravity", "codex", "all"], default="all")

    init_p = sub.add_parser("init", help="Interactive setup for .vibecodesecurity.json and optional baseline")
    init_p.add_argument("target", nargs="?", default=".", help="Path to repository to initialize")
    init_p.add_argument("-y", "--yes", action="store_true", help="Accept defaults non-interactively")

    sub.add_parser("mcp", help="Run stdio MCP (Model Context Protocol) server for AI agents")

    rep_p = sub.add_parser("report", help="Serve local HTML security dashboard")
    rep_p.add_argument("target", nargs="?", default=".", help="Path to repository to scan")
    rep_p.add_argument("--serve", action="store_true", help="Start localhost dashboard server")
    rep_p.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    rep_p.add_argument("--lang", choices=["vi", "en"], default="vi")

    url_p = sub.add_parser("check-url", help="Passive read-only HTTP header, cookie, and CORS check for a website URL")
    url_p.add_argument("url", help="Target website URL (e.g. https://example.com)")
    url_p.add_argument("--format", choices=["md", "json"], default="md")
    url_p.add_argument("--timeout", type=int, default=10)

    fix_p = sub.add_parser("fix", help="Preview (dry-run) or apply safe deterministic security fixes")
    fix_p.add_argument("target", nargs="?", default=".", help="Path to repository")
    fix_p.add_argument("--apply", action="store_true", help="Write fixes directly to files (default is dry-run)")
    fix_p.add_argument("--out", help="Save unified diff patch to a file (e.g. vibecodesecurity-reports/suggested.patch)")

    sub.add_parser("version", help="Print version")

    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"vibecodesecurity {__version__}")
        return 0
    if args.command == "install-skill":
        return install_skill(args.tool)
    if args.command == "init":
        return init_project(Path(args.target), yes=args.yes)
    if args.command == "mcp":
        return serve_mcp()
    if args.command == "report":
        return serve_report_dashboard(Path(args.target), port=args.port, lang=args.lang)
    if args.command == "check-url":
        report = check_live_url(args.url, timeout=args.timeout)
        print(format_url_check(report, fmt=args.format), end="")
        if "error" in report:
            return 2
        return 1 if report.get("verdict") == "FAIL" else 0
    if args.command == "fix":
        count, changed, diff_text = plan_and_apply_fixes(Path(args.target), apply=args.apply)
        if args.out and diff_text:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(diff_text, encoding="utf-8")
        if count == 0:
            print("No safe deterministic fixes found.")
            return 0
        if diff_text:
            print(diff_text, end="")
        mode = "Applied" if args.apply else "Dry-run preview"
        print(f"\n{mode}: {count} safe fix(es) across {len(changed)} file(s).")
        if not args.apply:
            print("Re-run with --apply to write these changes.")
        return 0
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
    private_rules_path = Path(args.private_rules) if args.private_rules else None
    result = run_scan(
        target=target,
        run_sca=not args.no_sca,
        baseline_path=baseline_path,
        write_context_draft=not args.no_context,
        scope=scope,
        private_rules_path=private_rules_path,
        with_semgrep=args.with_semgrep,
        with_trivy=args.with_trivy,
    )

    if args.save_baseline:
        save_baseline(Path(args.save_baseline), result.findings, expire_days=args.baseline_expire_days)

    if args.format == "json":
        rendered = render_json(result)
    elif args.format == "sarif":
        rendered = render_sarif(result)
    elif args.format == "compact":
        rendered = render_compact(result)
    elif args.format == "html":
        rendered = render_html(result, lang=args.lang)
    else:
        rendered = render_markdown(result, lang=args.lang)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Report saved to {out_path} ({result.verdict}, {len(result.findings)} findings, {result.duration_ms} ms)")
    else:
        stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
        ext = "txt" if args.format == "compact" else args.format
        default_dir = (target.parent if target.is_file() else target) / "vibecodesecurity-reports"
        default_dir.mkdir(parents=True, exist_ok=True)
        out_path = default_dir / f"scan-{stamp}.{ext}"
        out_path.write_text(rendered, encoding="utf-8")
        print(rendered)
        print(f"Saved: {out_path}", file=sys.stderr)

    cfg = load_config(target) if target.is_dir() else None
    fail_on = args.fail_on if args.fail_on is not None else (cfg.fail_on if cfg and cfg.fail_on else "high")
    if args.strict:
        fail_on = "medium"
    if fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[fail_on.upper()]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in result.findings):
        return 1
    return 0
