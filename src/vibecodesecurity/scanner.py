from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "storage",
    ".idea",
    ".vscode",
    "vbsec-reports",
    "vibecodesecurity-reports",
    ".vibecodesecurity",
    ".vbsec-tmp",
    "coverage",
}

SKIP_SUFFIXES = {
    ".map",
    ".min.js",
    ".min.css",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".mp4",
    ".mp3",
    ".ogg",
    ".wav",
    ".lock",
    ".sqlite",
    ".db",
    ".phar",
}

SKIP_SUBPATHS = (
    "public/build/",
    "public/hot",
    "bootstrap/cache/",
    "bootstrap/ssr/",
)

EXT_LANG = {
    ".php": "php",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".py": "python",
    ".cs": "dotnet",
    ".dart": "dart",
    ".rb": "ruby",
    ".java": "java",
    ".rs": "rust",
}

MAX_FILE_BYTES = 2 * 1024 * 1024

TENANT_RE = re.compile(r"\b(workspace_id|tenant_id|organization_id|org_id|company_id|shop_id)\b")
AI_MCP_RE = re.compile(
    r"\b(ModelContextProtocol|@modelcontextprotocol|mcp\.server|openai|anthropic|@anthropic-ai|"
    r"langchain|langgraph|llamaindex|gemini|GoogleGenerativeAI|chat\.completions|"
    r"transformers|huggingface|trust_remote_code|allow_dangerous_deserialization|dangerouslySkipPermissions)\b",
    re.IGNORECASE,
)


def git_info(target: Path) -> tuple[str, str]:
    """Safely read git commit & branch, handling non-git repos and unborn HEAD."""
    def _run(*args: str) -> str:
        try:
            proc = subprocess.run(
                ["git", "-C", str(target), *args],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            return proc.stdout.strip() if proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    if _run("rev-parse", "--is-inside-work-tree") != "true":
        return "no-git", "no-git"
    commit = _run("rev-parse", "--short", "HEAD") or "unborn"
    branch = _run("rev-parse", "--abbrev-ref", "HEAD") or "unborn"
    return commit, branch


def git_changed_files(target: Path, mode: str) -> list[Path] | None:
    """Return changed files for diff/staged/range:<ref> modes, or None if git unavailable."""
    def _run(*args: str) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                ["git", "-C", str(target), *args],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            return proc.returncode, proc.stdout
        except (OSError, subprocess.SubprocessError):
            return 1, ""

    rc, out = _run("rev-parse", "--is-inside-work-tree")
    if rc != 0 or out.strip() != "true":
        return None

    rels: set[str] = set()
    if mode == "staged":
        _, text = _run("diff", "--cached", "--name-only", "--diff-filter=d")
        rels.update(line.strip() for line in text.splitlines() if line.strip())
    elif mode == "diff":
        rc1, text1 = _run("diff", "--name-only", "--diff-filter=d", "HEAD")
        if rc1 != 0:
            _, text1 = _run("diff", "--cached", "--name-only", "--diff-filter=d")
        _, text2 = _run("ls-files", "--others", "--exclude-standard")
        rels.update(line.strip() for line in (text1 + "\n" + text2).splitlines() if line.strip())
    elif mode.startswith("range:"):
        spec = mode[len("range:") :].strip()
        if not spec or spec.startswith("-"):
            return None
        _, text = _run("diff", "--name-only", "--diff-filter=d", spec, "--")
        rels.update(line.strip() for line in text.splitlines() if line.strip())

    paths: list[Path] = []
    for rel in sorted(rels):
        p = target / rel
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
            if not any(rel.lower().endswith(suf) for suf in SKIP_SUFFIXES) and rel != ".env":
                paths.append(p)
    return paths


def iter_source_files(target: Path) -> tuple[list[Path], int]:
    """Walk target skipping binaries, caches, build artifacts, and giant files."""
    files: list[Path] = []
    skipped = 0
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        root_path = Path(root)
        rel_root = root_path.relative_to(target).as_posix()
        if rel_root != ".":
            norm_root = rel_root + "/"
            if any(norm_root.startswith(p) for p in SKIP_SUBPATHS):
                dirs[:] = []
                skipped += len(names)
                continue
        for name in names:
            p = root_path / name
            rel = p.relative_to(target).as_posix()
            if name == ".env":
                skipped += 1
                continue
            if any(rel.startswith(sp) for sp in SKIP_SUBPATHS):
                skipped += 1
                continue
            lower = name.lower()
            if any(lower.endswith(suf) for suf in SKIP_SUFFIXES):
                skipped += 1
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            files.append(p)
    files.sort()
    return files, skipped


def detect_stack(
    target: Path, files: list[Path]
) -> tuple[dict[str, int], list[str], list[str], int, bool]:
    lang_counter: Counter[str] = Counter()
    tenant_files = 0
    has_ai = False
    frameworks: set[str] = set()

    if (target / "artisan").exists() or (target / "composer.json").exists():
        composer = _safe_read(target / "composer.json")
        if "laravel/framework" in composer:
            frameworks.add("laravel")
        if "inertiajs/inertia-laravel" in composer:
            frameworks.add("inertia")
    if (target / "package.json").exists():
        pkg = _safe_read(target / "package.json")
        if '"react"' in pkg:
            frameworks.add("react")
        if '"next"' in pkg:
            frameworks.add("nextjs")
        if '"vue"' in pkg:
            frameworks.add("vue")
        if '"express"' in pkg:
            frameworks.add("express")
        if '"@nestjs/core"' in pkg:
            frameworks.add("nestjs")
    if (target / "go.mod").exists():
        frameworks.add("go")
    if (target / "pyproject.toml").exists() or (target / "requirements.txt").exists():
        frameworks.add("python")

    for f in files:
        ext = f.suffix.lower()
        lang = EXT_LANG.get(ext)
        if lang:
            lang_counter[lang] += 1
        rel = f.relative_to(target).as_posix()
        # Only inspect source code for tenant/AI signals (skip tests/docs)
        if rel.startswith(("tests/", "docs/", "examples/")):
            continue
        if ext in {".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".py", ".cs", ".dart"}:
            text = _safe_read(f, limit=65_536)
            if TENANT_RE.search(text):
                tenant_files += 1
            if not has_ai and AI_MCP_RE.search(text):
                has_ai = True

    total_code = sum(lang_counter.values()) or 1
    primary = [lang for lang, cnt in lang_counter.most_common() if cnt / total_code >= 0.2]
    if not primary and lang_counter:
        primary = [lang_counter.most_common(1)[0][0]]
    return dict(lang_counter.most_common()), primary, sorted(frameworks), tenant_files, has_ai


def _safe_read(path: Path, limit: int = 200_000) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""
