"""Safe deterministic autofix engine (dry-run unified diff by default; zero dependencies)."""
from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Callable

from .scanner import iter_source_files

FixRule = tuple[str, str, set[str], Callable[[str], str]]

_ENV_NAMES = {".env.example", ".env.sample", ".env.template"}


def _fix_yaml_load(line: str) -> str:
    if "SafeLoader" in line or "safe_load" in line:
        return line
    return re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line)  # vibecodesecurity-ignore


def _fix_env_secure_cookie(line: str) -> str:
    return re.sub(r"^(\s*SESSION_SECURE_COOKIE\s*=\s*)false\b", r"\1true", line, flags=re.IGNORECASE)


def _fix_httponly(line: str) -> str:
    return re.sub(r"(\bhttpOnly['\"]?\s*[:=]\s*)false\b", r"\1true", line, flags=re.IGNORECASE)


def _fix_django_secure_cookie(line: str) -> str:
    return re.sub(
        r"\b(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*False\b",
        r"\1 = True",
        line,
    )


def _fix_nginx_autoindex(line: str) -> str:
    return re.sub(r"\bautoindex\s+on\b", "autoindex off", line, flags=re.IGNORECASE)


def _fix_htaccess_indexes(line: str) -> str:
    return re.sub(r"(Options\s+[^\n]*)\+Indexes\b", r"\1-Indexes", line, flags=re.IGNORECASE)


def _fix_target_blank(line: str) -> str:
    if re.search(r'\brel\s*=', line, re.IGNORECASE):
        return line
    return re.sub(
        r'(<a\b[^>]*\btarget\s*=\s*[\'"]_blank[\'"][^>]*)(>)',
        r'\1 rel="noopener noreferrer"\2',
        line,
        flags=re.IGNORECASE,
    )


def _fix_debugger_stmt(line: str) -> str:
    if re.match(r"^\s*debugger\s*;?\s*$", line):
        return ""
    return line


FIX_RULES: list[FixRule] = [
    ("FIX-YAML-SAFE-LOAD", "Use yaml.safe_load()", {".py"}, _fix_yaml_load),  # vibecodesecurity-ignore
    ("FIX-DJANGO-SECURE-COOKIE", "Enable Django secure cookie flags", {".py"}, _fix_django_secure_cookie),
    ("FIX-HTTPONLY-COOKIE", "Enable httpOnly on cookies", {".js", ".jsx", ".ts", ".tsx", ".mjs"}, _fix_httponly),
    ("FIX-TARGET-BLANK-REL", 'Add rel="noopener noreferrer" to target="_blank"', {".html", ".jsx", ".tsx", ".vue", ".svelte"}, _fix_target_blank),
    ("FIX-REMOVE-DEBUGGER", "Remove leftover debugger statement", {".js", ".jsx", ".ts", ".tsx"}, _fix_debugger_stmt),
]


def plan_and_apply_fixes(
    target: Path,
    apply: bool = False,
) -> tuple[int, list[str], str]:
    """Scan target for safe deterministic fixes.

    Returns (fix_count, changed_files, unified_diff_text).
    """
    target = target.resolve()
    files, _ = iter_source_files(target)
    changed_files: list[str] = []
    diffs: list[str] = []
    total_fixes = 0

    for f in files:
        rel = f.relative_to(target).as_posix()
        if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/", "scripts/")):
            continue
        name_lower = f.name.lower()
        ext = f.suffix.lower()

        active_rules: list[FixRule] = [r for r in FIX_RULES if ext in r[2]]
        if name_lower in _ENV_NAMES:
            active_rules.append(("FIX-ENV-SECURE-COOKIE", "Set SESSION_SECURE_COOKIE=true", set(), _fix_env_secure_cookie))
        if name_lower == "nginx.conf":
            active_rules.append(("FIX-NGINX-AUTOINDEX", "Disable Nginx autoindex", set(), _fix_nginx_autoindex))
        if name_lower == ".htaccess":
            active_rules.append(("FIX-HTACCESS-INDEXES", "Disable Apache directory listing", set(), _fix_htaccess_indexes))
        if not active_rules:
            continue

        try:
            original = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        orig_lines = original.splitlines(keepends=True)
        new_lines: list[str] = []
        file_fixes = 0

        for idx, line in enumerate(orig_lines):
            prev = orig_lines[idx - 1] if idx > 0 else ""
            if "vibecodesecurity-ignore" in line or "vibecodesecurity-ignore" in prev:
                new_lines.append(line)
                continue
            ending = "\n" if line.endswith("\n") else ""
            body = line[:-1] if ending else line
            updated = body
            for _rid, _desc, _exts, fn in active_rules:
                candidate = fn(updated)
                if candidate != updated:
                    updated = candidate
                    file_fixes += 1
            if updated == "" and re.match(r"^\s*debugger\s*;?\s*$", body):
                continue
            new_lines.append(updated + ending)

        if file_fixes > 0 and new_lines != orig_lines:
            total_fixes += file_fixes
            changed_files.append(rel)
            diff_lines = difflib.unified_diff(
                orig_lines,
                new_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
            diffs.extend(diff_lines)
            if apply:
                f.write_text("".join(new_lines), encoding="utf-8")

    return total_fixes, changed_files, "".join(diffs)
