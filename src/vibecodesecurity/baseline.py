from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from .models import Finding


def load_baseline(path: Path) -> set[str]:
    """Load non-expired suppressed finding fingerprints from baseline.json."""
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    today = date.today().isoformat()
    active: set[str] = set()
    for item in data.get("suppressed", []):
        if isinstance(item, str):
            active.add(item)
        elif isinstance(item, dict) and item.get("fingerprint"):
            exp = item.get("expires")
            if not exp or str(exp) >= today:
                active.add(str(item["fingerprint"]))
    return active


def save_baseline(path: Path, findings: list[Finding], expire_days: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    expires_val = (date.today() + timedelta(days=expire_days)).isoformat() if expire_days and expire_days > 0 else None
    payload = {
        "tool": "vibecodesecurity",
        "generated": date.today().isoformat(),
        "suppressed": [
            {
                "fingerprint": f.fingerprint,
                "rule_id": f.rule_id,
                "file": f.file,
                "line": f.line,
                "reason": "baselined",
                "expires": expires_val,
            }
            for f in findings
        ],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def filter_findings(findings: list[Finding], suppressed: set[str]) -> tuple[list[Finding], int]:
    if not suppressed:
        return findings, 0
    kept = [f for f in findings if f.fingerprint not in suppressed]
    return kept, len(findings) - len(kept)
