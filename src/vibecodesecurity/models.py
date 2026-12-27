from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    title: str
    message: str
    fix: str
    cwe: str = ""
    snippet: str = ""
    source: str = "static"
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        if not self.fingerprint:
            norm_snip = " ".join(self.snippet.split()) if self.snippet else ""
            anchor = norm_snip if norm_snip else f"{self.line}|{self.title}"
            raw = f"{self.rule_id}|{self.file}|{anchor}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RouteEntry:
    method: str
    path: str
    handler: str
    file: str
    line: int
    has_right_gate: bool
    has_can_gate: bool
    has_auth_gate: bool
    without_scoped_bindings: bool = False
    is_mutation: bool = False
    raw_line: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    version: str
    date: str
    git_commit: str
    git_branch: str
    files_scanned: int
    files_skipped: int
    language_counts: dict[str, int]
    primary_languages: list[str]
    frameworks: list[str]
    has_multi_tenant: bool
    tenant_files_count: int
    has_ai_mcp: bool
    rules_skipped: list[str]
    findings: list[Finding] = field(default_factory=list)
    suppressed_count: int = 0
    routes: list[RouteEntry] = field(default_factory=list)
    sca_summary: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0

    @property
    def counts(self) -> dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            key = f.severity.lower()
            if key in out:
                out[key] += 1
        return out

    @property
    def verdict(self) -> str:
        c = self.counts
        if c["critical"] > 0:
            return "FAIL"
        if c["high"] > 0:
            return "WARN"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "vibecodesecurity",
            "version": self.version,
            "verdict": self.verdict,
            "summary": {**self.counts, "suppressed": self.suppressed_count},
            "target": self.target,
            "git_commit": self.git_commit,
            "git_branch": self.git_branch,
            "date": self.date,
            "duration_ms": self.duration_ms,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "primary_languages": self.primary_languages,
            "language_counts": self.language_counts,
            "frameworks": self.frameworks,
            "has_multi_tenant": self.has_multi_tenant,
            "tenant_files_count": self.tenant_files_count,
            "has_ai_mcp": self.has_ai_mcp,
            "rules_skipped": self.rules_skipped,
            "routes_analyzed": len(self.routes),
            "sca_summary": self.sca_summary,
            "findings": [f.to_dict() for f in self.findings],
            "routes": [r.to_dict() for r in self.routes],
        }
