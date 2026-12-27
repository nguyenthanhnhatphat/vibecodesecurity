from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

BUG_RULES: list[tuple[str, str, str, str, str, re.Pattern[str]]] = [
    (
        "BUG-EMPTY-CATCH",
        "MEDIUM",
        "CWE-390",
        "Silently swallowed exception (empty catch/except block)",
        "Log the error or handle it explicitly; empty catch blocks hide production failures and corrupt state.",
        re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|\bexcept\b[^:\n]*:\s*pass\b"),
    ),
    (
        "BUG-BARE-EXCEPT",
        "LOW",
        "CWE-396",
        "Python bare `except:` catches system exits and interrupts",
        "Catch a specific exception class (e.g. `except ValueError as err:`) instead of bare `except:`.",
        re.compile(r"^\s*except\s*:\s*$"),
    ),
    (
        "BUG-DEBUG-ARTIFACT",
        "MEDIUM",
        "CWE-489",
        "Leftover debug breakpoint or dump call in source code",
        "Remove debugger/breakpoint/dd/var_dump calls before deploying to production.",
        re.compile(r"(?<![:>a-zA-Z0-9_])(?:debugger\s*;|breakpoint\s*\(\s*\)|var_dump\s*\(|dd\s*\()"),
    ),
    (
        "BUG-LOCALHOST-HARDCODED",
        "LOW",
        "CWE-489",
        "Hardcoded localhost/127.0.0.1 URL in source code",
        "Read service URLs from environment variables/config rather than hardcoding localhost.",
        re.compile(r"https?://(?:localhost|127\.0\.0\.1)(?::\d+)?/"),
    ),
    (
        "CODE-TODO-MARKER",
        "INFO",
        "",
        "Unresolved FIXME/HACK/SECURITY comment",
        "Review and track unresolved FIXME/HACK/SECURITY markers before release.",
        re.compile(r"\b(?:FIXME|HACK|XXX|SECURITY-TODO)\b"),
    ),
]


def scan_quality_bugs(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Detect common production bugs and code-quality issues in web/backend/mobile source files."""
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/", "scripts/")):
        return []
    if path.suffix.lower() not in {".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go", ".kt", ".java", ".swift", ".dart"}:
        return []
    if path.name.endswith((".test.ts", ".test.tsx", ".spec.ts", ".spec.js")):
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
        if not stripped:
            continue
        if "vibecodesecurity-ignore" in stripped or (idx >= 2 and "vibecodesecurity-ignore" in lines[idx - 2]):
            continue

        is_comment = stripped.startswith(("//", "#", "/*", "*"))
        for rule_id, sev, cwe, title, fix, pat in BUG_RULES:
            if rule_id == "CODE-TODO-MARKER":
                if not is_comment:
                    continue
            elif is_comment:
                continue
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        file=rel,
                        line=idx,
                        cwe=cwe,
                        title=title,
                        message=f"Code quality / bug check triggered at {rel}:{idx}.",
                        fix=fix,
                        snippet=stripped[:180],
                        source="quality",
                    )
                )

    return findings
