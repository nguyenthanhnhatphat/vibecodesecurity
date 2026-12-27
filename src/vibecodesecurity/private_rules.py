from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .models import Finding


@dataclass
class CustomRule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    title: str
    message: str
    fix: str
    cwe: str = ""
    extensions: tuple[str, ...] = ()


def load_private_rules(path: Path) -> list[CustomRule]:
    """Load private, team-specific regex rules from a local JSON file (never committed to public scanner repos)."""
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw.get("rules", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []

    rules: list[CustomRule] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rid = str(item.get("id") or item.get("rule_id") or "").strip().upper()
        pat_str = str(item.get("pattern") or "").strip()
        if not rid or not pat_str:
            continue
        try:
            pat = re.compile(pat_str)
        except re.error:
            continue
        sev = str(item.get("severity") or "MEDIUM").upper()
        if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            sev = "MEDIUM"
        exts = tuple(
            e if e.startswith(".") else f".{e}"
            for e in (item.get("extensions") or [])
            if isinstance(e, str) and e.strip()
        )
        rules.append(
            CustomRule(
                rule_id=rid,
                severity=sev,
                pattern=pat,
                title=str(item.get("title") or f"Private rule matched: {rid}"),
                message=str(item.get("message") or f"Matched private team rule {rid}."),
                fix=str(item.get("fix") or "Review against your internal security policy."),
                cwe=str(item.get("cwe") or ""),
                extensions=exts,
            )
        )
    return rules


def scan_private_rules(
    target: Path,
    path: Path,
    rules: list[CustomRule],
    content: str | None = None,
) -> list[Finding]:
    """Run private local rules against a single source file."""
    if not rules:
        return []
    rel = path.relative_to(target).as_posix()
    ext = path.suffix.lower()
    applicable = [r for r in rules if not r.extensions or ext in r.extensions]
    if not applicable:
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        prev = lines[idx - 2] if idx >= 2 else ""
        if "vibecodesecurity-ignore" in stripped or "vibecodesecurity-ignore" in prev:
            continue
        for rule in applicable:
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        file=rel,
                        line=idx,
                        cwe=rule.cwe,
                        title=rule.title,
                        message=rule.message,
                        fix=rule.fix,
                        snippet=stripped[:180],
                        source="private-rule",
                    )
                )
    return findings
