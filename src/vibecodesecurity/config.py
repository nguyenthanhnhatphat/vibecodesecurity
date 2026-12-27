from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScanConfig:
    disabled_rules: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=list)
    fail_on: str | None = None
    sanitizers: list[str] = field(default_factory=list)

    def is_ignored_path(self, rel_posix: str) -> bool:
        for prefix in self.ignore_paths:
            norm = prefix.strip().lstrip("./")
            if not norm:
                continue
            if rel_posix == norm or rel_posix.startswith(norm.rstrip("/") + "/"):
                return True
        return False


def load_config(target: Path) -> ScanConfig:
    """Load optional .vibecodesecurity.json configuration from the repository root."""
    cfg_path = target / ".vibecodesecurity.json"
    if not cfg_path.is_file():
        return ScanConfig()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ScanConfig()
    if not isinstance(data, dict):
        return ScanConfig()

    disabled = {str(r).upper().strip() for r in data.get("disabled_rules", []) if r}
    ignore_paths = [str(p).strip() for p in data.get("ignore_paths", []) if p]
    sanitizers = [str(s).strip() for s in data.get("sanitizers", []) if s]
    fail_on_raw = data.get("fail_on")
    fail_on = str(fail_on_raw).lower().strip() if fail_on_raw in {"none", "critical", "high", "medium", "low"} else None
    return ScanConfig(disabled_rules=disabled, ignore_paths=ignore_paths, fail_on=fail_on, sanitizers=sanitizers)
