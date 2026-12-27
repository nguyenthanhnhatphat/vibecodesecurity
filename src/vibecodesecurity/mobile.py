from __future__ import annotations

import re
import time
import zipfile
from datetime import date
from pathlib import Path

from . import __version__
from .models import Finding, ScanResult
from .sinks import SECRET_PATTERNS

MOBILE_MAX_ENTRY_BYTES = 8 * 1024 * 1024
MOBILE_MAX_TOTAL_BYTES = 80 * 1024 * 1024

TEXT_EXTS_IN_ARCHIVE = {
    ".xml",
    ".plist",
    ".json",
    ".js",
    ".jsbundle",
    ".txt",
    ".properties",
    ".cfg",
    ".ini",
    ".env",
    ".strings",
    ".yaml",
    ".yml",
    ".html",
    ".config",
}

SENSITIVE_BUNDLE_FILES = re.compile(
    r"(^|/)(?:\.env(?:\..+)?|id_rsa|id_ed25519|.*\.(?:pem|key|p12|pfx|jks|keystore|mobileprovision\.bak|map))$",
    re.IGNORECASE,
)

# Mobile source rules (Android XML, iOS plist, Flutter Dart, React Native)
MOBILE_SOURCE_RULES: list[tuple[str, str, str, str, str, re.Pattern[str]]] = [
    (
        "MOBILE-DEBUGGABLE",
        "HIGH",
        "CWE-489",
        "Android app has android:debuggable=\"true\"",
        "Set android:debuggable=\"false\" (or omit it) in release builds.",
        re.compile(r'android:debuggable\s*=\s*"true"', re.IGNORECASE),
    ),
    (
        "MOBILE-CLEARTEXT-TRAFFIC",
        "HIGH",
        "CWE-319",
        "Android app allows plaintext HTTP cleartext traffic",
        "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS via network_security_config.xml.",
        re.compile(r'android:usesCleartextTraffic\s*=\s*"true"', re.IGNORECASE),
    ),
    (
        "MOBILE-ALLOW-BACKUP",
        "MEDIUM",
        "CWE-530",
        "Android app enables automatic ADB/cloud backups",
        "Set android:allowBackup=\"false\" or exclude sensitive tokens/DBs using fullBackupContent.",
        re.compile(r'android:allowBackup\s*=\s*"true"', re.IGNORECASE),
    ),
    (
        "MOBILE-IOS-ATS-DISABLED",
        "HIGH",
        "CWE-319",
        "iOS App Transport Security (ATS) allows arbitrary HTTP loads",
        "Remove NSAllowsArbitraryLoads=true from Info.plist and require HTTPS for all endpoints.",
        re.compile(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>", re.IGNORECASE | re.DOTALL),
    ),
    (
        "MOBILE-INSECURE-STORAGE",
        "HIGH",
        "CWE-312",
        "Sensitive token/secret stored in unencrypted mobile preferences",
        "Use FlutterSecureStorage, iOS Keychain, or Android EncryptedSharedPreferences instead of SharedPreferences/AsyncStorage.",
        re.compile(
            r"(?:SharedPreferences|AsyncStorage|UserDefaults)[^\n]{0,120}"
            r"(?:token|secret|password|jwt|api[_-]?key|session)",
            re.IGNORECASE,
        ),
    ),
    (
        "MOBILE-WEBVIEW-RISK",
        "HIGH",
        "CWE-749",
        "WebView exposes native JavaScript bridge or file access",
        "Disable addJavascriptInterface / allowFileAccessFromFileURLs unless strictly needed and allowlist loaded origins.",
        re.compile(r"\b(?:addJavascriptInterface|setAllowFileAccessFromFileURLs\s*\(\s*true|allowsArbitraryLoadsInWebContent)\b"),
    ),
]


def scan_mobile_source(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Scan Android/iOS/Flutter/React Native source files for mobile security issues."""
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")):
        return []
    if path.suffix.lower() not in {".xml", ".plist", ".dart", ".kt", ".java", ".swift", ".m", ".mm", ".ts", ".tsx", ".js", ".jsx"}:
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    findings: list[Finding] = []
    # Check multi-line ATS rule on full plist content
    if path.suffix.lower() == ".plist":
        for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
            if rule_id == "MOBILE-IOS-ATS-DISABLED":
                m = pat.search(content)
                if m:
                    line_no = content.count("\n", 0, m.start()) + 1
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=sev,
                            file=rel,
                            line=line_no,
                            cwe=cwe,
                            title=title,
                            message=f"Detected {rule_id} in {rel}:{line_no}.",
                            fix=fix,
                            snippet="NSAllowsArbitraryLoads -> true",
                            source="mobile-source",
                        )
                    )

    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue
        if "vibecodesecurity-ignore" in stripped:
            continue
        for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
            if rule_id == "MOBILE-IOS-ATS-DISABLED":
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
                        message=f"Mobile security rule {rule_id} matched in {rel}:{idx}.",
                        fix=fix,
                        snippet=stripped[:180],
                        source="mobile-source",
                    )
                )
    return findings


def scan_mobile_archive(archive_path: Path) -> ScanResult:
    """Directly scan an Android .apk or iOS .ipa archive using Python stdlib zipfile."""
    started = time.perf_counter()
    kind = archive_path.suffix.lower().lstrip(".")
    findings: list[Finding] = []
    files_scanned = 0
    files_skipped = 0
    total_bytes_read = 0

    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except (zipfile.BadZipFile, OSError) as err:
        findings.append(
            Finding(
                rule_id="MOBILE-INVALID-ARCHIVE",
                severity="INFO",
                file=archive_path.name,
                line=1,
                title=f"Unable to open {kind.upper()} archive",
                message=str(err),
                fix="Verify the file is a valid ZIP-based .apk or .ipa package.",
                source="mobile-archive",
            )
        )
        return ScanResult(
            target=str(archive_path.resolve()),
            version=__version__,
            date=date.today().isoformat(),
            git_commit="archive",
            git_branch=kind,
            files_scanned=0,
            files_skipped=0,
            language_counts={kind: 1},
            primary_languages=[kind],
            frameworks=[f"mobile-{kind}"],
            has_multi_tenant=False,
            tenant_files_count=0,
            has_ai_mcp=False,
            rules_skipped=["LLM-PROMPT-INJECTION", "EXCESSIVE-AGENCY", "TENANT-ISOLATION"],
            findings=findings,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            # 1. Sensitive files bundled inside APK / IPA
            if SENSITIVE_BUNDLE_FILES.search(name):
                sev = "CRITICAL" if re.search(r"(\.env|\.pem|\.key|\.p12|\.pfx|\.jks|\.keystore|id_rsa|id_ed25519)$", name, re.IGNORECASE) else "LOW"
                findings.append(
                    Finding(
                        rule_id="MOBILE-SENSITIVE-FILE-BUNDLED",
                        severity=sev,
                        file=f"{archive_path.name}!/{name}",
                        line=1,
                        cwe="CWE-312",
                        title=f"Sensitive file bundled inside {kind.upper()}: {Path(name).name}",
                        message=f"Archive contains '{name}', which should never be shipped inside a release {kind.upper()}.",
                        fix="Exclude secrets, keystores, .env files, and source maps from release mobile builds.",
                        snippet=name[:180],
                        source="mobile-archive",
                    )
                )

            ext = Path(name).suffix.lower()
            is_manifest = name.endswith(("AndroidManifest.xml", "Info.plist")) or Path(name).name.startswith(".env")
            if not (is_manifest or ext in TEXT_EXTS_IN_ARCHIVE):
                files_skipped += 1
                continue
            if info.file_size > MOBILE_MAX_ENTRY_BYTES or total_bytes_read + info.file_size > MOBILE_MAX_TOTAL_BYTES:
                files_skipped += 1
                continue

            try:
                raw = zf.read(info)
            except (OSError, RuntimeError, zipfile.BadZipFile):
                files_skipped += 1
                continue
            total_bytes_read += len(raw)
            files_scanned += 1
            text = raw.decode("utf-8", errors="ignore")

            # 2. Hardcoded secrets inside assets / JS bundles / strings / manifests
            for label, sev, pat in SECRET_PATTERNS:
                m = pat.search(text)
                if m:
                    line_no = text.count("\n", 0, m.start()) + 1
                    findings.append(
                        Finding(
                            rule_id="HARDCODED-SECRET",
                            severity=sev,
                            file=f"{archive_path.name}!/{name}",
                            line=line_no,
                            cwe="CWE-798",
                            title=f"Possible hardcoded secret inside {kind.upper()}: {label}",
                            message=f"Found pattern matching {label} in bundled file '{name}'.",
                            fix="Rotate the secret immediately and fetch secrets dynamically via authenticated backend APIs.",
                            snippet=f"{label} ...[redacted]",
                            source="mobile-archive",
                        )
                    )

            # 3. Mobile config security flags inside archive
            for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
                if pat.search(text):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=sev,
                            file=f"{archive_path.name}!/{name}",
                            line=1,
                            cwe=cwe,
                            title=title,
                            message=f"Detected {rule_id} inside packaged {kind.upper()} file '{name}'.",
                            fix=fix,
                            snippet=name[:180],
                            source="mobile-archive",
                        )
                    )

    # Deduplicate by fingerprint
    seen: set[str] = set()
    unique = []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)

    return ScanResult(
        target=str(archive_path.resolve()),
        version=__version__,
        date=date.today().isoformat(),
        git_commit="archive",
        git_branch=kind,
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        language_counts={kind: 1},
        primary_languages=[kind],
        frameworks=[f"mobile-{kind}"],
        has_multi_tenant=False,
        tenant_files_count=0,
        has_ai_mcp=False,
        rules_skipped=["LLM-PROMPT-INJECTION", "EXCESSIVE-AGENCY", "TENANT-ISOLATION"],
        findings=unique,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
