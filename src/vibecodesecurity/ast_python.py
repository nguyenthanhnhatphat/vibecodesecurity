from __future__ import annotations

import ast
from pathlib import Path

from .models import Finding

SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_output", "check_call"}


def scan_python_ast(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Zero-dependency AST scanner for multi-line Python sinks & basic taint tracking."""
    if path.suffix.lower() != ".py":
        return []
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")) or rel == "scripts/benchmark.py":
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[Finding] = []

    def _is_ignored(lineno: int) -> bool:
        cur = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
        prev = lines[lineno - 2] if 1 < lineno <= len(lines) else ""
        return "vibecodesecurity-ignore" in cur or "vibecodesecurity-ignore" in prev

    def _snippet(lineno: int) -> str:
        return lines[lineno - 1].strip()[:180] if 0 < lineno <= len(lines) else ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        if _is_ignored(lineno):
            continue

        # 1. subprocess.*(..., shell=True) — catches multi-line calls
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in SUBPROCESS_FUNCS
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
        ):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append(
                        Finding(
                            rule_id="COMMAND-INJECTION",
                            severity="HIGH",
                            file=rel,
                            line=lineno,
                            cwe="CWE-78",
                            title="Python subprocess executed with shell=True",
                            message=f"AST detected subprocess.{node.func.attr}(..., shell=True) at {rel}:{lineno}.",
                            fix="Pass an argument list with shell=False instead of invoking a shell.",
                            snippet=_snippet(lineno),
                            source="python-ast",
                        )
                    )

        # 2. yaml.load(...) without SafeLoader/CSafeLoader — catches multi-line calls
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "load"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
        ):
            has_safe_loader = any(
                kw.arg == "Loader"
                and (
                    (isinstance(kw.value, ast.Attribute) and "SafeLoader" in kw.value.attr)
                    or (isinstance(kw.value, ast.Name) and "SafeLoader" in kw.value.id)
                )
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    Finding(
                        rule_id="INSECURE-DESERIALIZATION",
                        severity="HIGH",
                        file=rel,
                        line=lineno,
                        cwe="CWE-502",
                        title="Unsafe YAML load without SafeLoader",
                        message=f"AST detected yaml.load() without SafeLoader at {rel}:{lineno}.",
                        fix="Use yaml.safe_load() instead of yaml.load() to prevent arbitrary code execution.",  # vibecodesecurity-ignore
                        snippet=_snippet(lineno),
                        source="python-ast",
                    )
                )

        # 3. pickle.load(s)(...)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"load", "loads"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
        ):
            findings.append(
                Finding(
                    rule_id="INSECURE-DESERIALIZATION",
                    severity="HIGH",
                    file=rel,
                    line=lineno,
                    cwe="CWE-502",
                    title="Unsafe Python pickle deserialization",
                    message=f"AST detected pickle.{node.func.attr}() at {rel}:{lineno}.",
                    fix="Never unpickle untrusted data; use JSON with schema validation.",
                    snippet=_snippet(lineno),
                    source="python-ast",
                )
            )

        # 4. cursor.execute(f"SELECT ... {var}") — multi-line f-string SQLi
        if isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr):
                raw_text = " ".join(
                    part.value for part in arg0.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
                ).upper()
                if any(k in raw_text for k in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ")):
                    findings.append(
                        Finding(
                            rule_id="SQL-INJECTION",
                            severity="HIGH",
                            file=rel,
                            line=lineno,
                            cwe="CWE-89",
                            title="Python execute() called with interpolated f-string SQL",
                            message=f"AST detected formatted SQL string inside execute() at {rel}:{lineno}.",
                            fix="Use parameterized query placeholders (%s, ?) instead of f-strings.",
                            snippet=_snippet(lineno),
                            source="python-ast",
                        )
                    )

        # 5. eval() / exec() builtin calls
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            findings.append(
                Finding(
                    rule_id="INSECURE-DESERIALIZATION",
                    severity="HIGH",
                    file=rel,
                    line=lineno,
                    cwe="CWE-95",
                    title=f"Dynamic Python code execution via {node.func.id}()",
                    message=f"AST detected {node.func.id}() call at {rel}:{lineno}.",
                    fix="Avoid eval()/exec() on dynamic input; use ast.literal_eval() for literals or explicit dispatch tables.",  # vibecodesecurity-ignore
                    snippet=_snippet(lineno),
                    source="python-ast",
                )
            )

    return findings
