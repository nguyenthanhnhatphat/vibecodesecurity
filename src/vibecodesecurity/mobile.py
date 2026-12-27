from __future__ import annotations

import plistlib
import re
import time
import zipfile
from datetime import date
from pathlib import Path

from . import __version__
from .axml import decode_axml, is_binary_axml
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

EMBEDDED_DB_FILES = re.compile(r"\.(?:sqlite|sqlite3|db|realm)$", re.IGNORECASE)
DEBUG_SYMBOL_FILES = re.compile(r"(?:\.dSYM/|\.sym$|\.pdb$|\.dbg$)", re.IGNORECASE)
PLAIN_JS_BUNDLE_FILES = re.compile(r"(^|/)(?:index\.android\.bundle|main\.jsbundle)$", re.IGNORECASE)
STRINGS_SECRET_RE = re.compile(
    r'<string\s+name="([^"]*(?:api[_-]?key|secret|token|password|client[_-]?secret|private[_-]?key|auth[_-]?key)[^"]*)"\s*>\s*([^<\s]{10,})\s*</string>',
    re.IGNORECASE,
)
SENSITIVE_ASSET_CONFIG_FILES = re.compile(
    r"(^|/)(?:google-services\.json|GoogleService-Info\.plist|"
    r"(?:assets|res/raw|Payload/[^/]+\.app)/.*(?:license|entitlement|pricing|remote_config|secrets?)[^/]*\.(?:json|ya?ml|xml|txt))$",
    re.IGNORECASE,
)
APK_SIG_ENTRY_RE = re.compile(r"^META-INF/[^/]+\.(?:RSA|DSA|EC)$", re.IGNORECASE)
SSL_PINNING_SIGNAL_RE = re.compile(
    r"(?:CertificatePinner|certificatePinner|network_security_config|pin-set|"
    r"TrustKit|SSLPinning|pinnedCertificates|SecurityContext)",
    re.IGNORECASE,
)
INTEGRITY_SIGNAL_RE = re.compile(
    r"(?:PlayIntegrity|IntegrityManager|SafetyNet|AppAttest|DCAppAttestService|"
    r"DeviceCheck|isDebuggerConnected|RootBeer|jailbreak|frida|ptrace|PT_DENY_ATTACH)",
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
    (
        "MOBILE-WEBVIEW-DEBUGGING",
        "HIGH",
        "CWE-489",
        "Android WebView remote debugging is enabled",
        "Guard setWebContentsDebuggingEnabled(true) with BuildConfig.DEBUG or remove it from release builds.",
        re.compile(r"setWebContentsDebuggingEnabled\s*\(\s*true\s*\)", re.IGNORECASE),
    ),
    (
        "MOBILE-NETWORK-USER-CA",
        "HIGH",
        "CWE-295",
        "Android network_security_config trusts user-installed CA certificates",
        "Remove <certificates src=\"user\" /> from release network_security_config.xml (only allow it inside <debug-overrides>) so proxies like Burp/mitmproxy cannot intercept traffic.",
        re.compile(r'<certificates\s+[^>]*src\s*=\s*"user"', re.IGNORECASE),
    ),
    (
        "MOBILE-TEST-ONLY",
        "HIGH",
        "CWE-489",
        "Android app has android:testOnly=\"true\"",
        "Remove android:testOnly=\"true\" from release builds.",
        re.compile(r'android:testOnly\s*=\s*"true"', re.IGNORECASE),
    ),
    (
        "MOBILE-EXPORTED-COMPONENT",
        "HIGH",
        "CWE-926",
        "Android component exported=\"true\" without permission restriction",
        "Set android:exported=\"false\" for internal components or guard them with an explicit android:permission.",
        re.compile(
            r"<(?:service|receiver|provider)\b(?![^>]*android:permission\s*=)[^>]*android:exported\s*=\s*\"true\"",
            re.IGNORECASE,
        ),
    ),
    (
        "MOBILE-TLS-PINNING-BYPASS",
        "CRITICAL",
        "CWE-295",
        "Mobile TLS verification / certificate pinning bypassed",
        "Remove trust-all TrustManagers, ALLOW_ALL_HOSTNAME_VERIFIER, and badCertificateCallback returning true; enforce TLS certificate pinning.",
        re.compile(
            r"(?:ALLOW_ALL_HOSTNAME_VERIFIER|badCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>|\{[^}]*return)\s*true|"
            r"NullHostnameVerifier|TrustAllCerts|TrustAllX509|SSLSocketFactory\.ALLOW_ALL|"
            r"onReceivedSslError[^;]*proceed\s*\(\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "MOBILE-OBFUSCATION-DISABLED",
        "HIGH",
        "CWE-656",
        "Android R8/ProGuard code obfuscation is disabled",
        "Set minifyEnabled true (or isMinifyEnabled = true) and shrinkResources true in release buildTypes to slow reverse engineering.",
        re.compile(r"\b(?:isMinifyEnabled\s*=\s*false|minifyEnabled\s+false)\b", re.IGNORECASE),
    ),
    (
        "MOBILE-CLIENT-BYPASS-FLAG",
        "HIGH",
        "CWE-602",
        "Hardcoded client-side bypass or privilege flag detected",
        "Remove hardcoded bypass/premium flags before release and verify licenses, subscriptions, and entitlements server-side.",
        re.compile(
            r"\b(?:bypassLicense|skipRootCheck|skipJailbreakCheck|disableSslPinning|isPremium|isPro|isSubscribed|bypassAuth)"
            r"\s*[:=]\s*true\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MOBILE-IOS-FILE-SHARING",
        "MEDIUM",
        "CWE-200",
        "iOS app exposes sandbox documents via File Sharing",
        "Set UIFileSharingEnabled=false and LSSupportsOpeningDocumentsInPlace=false unless users must access app documents externally.",
        re.compile(
            r"<key>\s*(?:UIFileSharingEnabled|LSSupportsOpeningDocumentsInPlace)\s*</key>\s*<true\s*/>",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]


def scan_mobile_source(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    """Scan Android/iOS/Flutter/React Native source files for mobile security issues."""
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")):
        return []
    is_gradle = path.name.lower() in {"build.gradle", "build.gradle.kts"}
    if not is_gradle and path.suffix.lower() not in {".xml", ".plist", ".dart", ".kt", ".java", ".swift", ".m", ".mm", ".ts", ".tsx", ".js", ".jsx"}:
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    findings: list[Finding] = []
    # Check multi-line plist rules on full plist content
    if path.suffix.lower() == ".plist":
        for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
            if rule_id in {"MOBILE-IOS-ATS-DISABLED", "MOBILE-IOS-FILE-SHARING"}:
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
                            snippet=m.group(0).replace("\n", " ")[:120],
                            source="mobile-source",
                        )
                    )

    src_lines = content.splitlines()
    for idx, line in enumerate(src_lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue
        prev = src_lines[idx - 2] if idx >= 2 else ""
        if "vibecodesecurity-ignore" in stripped or "vibecodesecurity-ignore" in prev:
            continue
        for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
            if rule_id in {"MOBILE-IOS-ATS-DISABLED", "MOBILE-IOS-FILE-SHARING"}:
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


def _decode_archive_entry(name: str, raw: bytes) -> str:
    """Decode text, binary Android AXML manifests, and binary Apple plists."""
    if name.endswith(".xml") and is_binary_axml(raw):
        decoded = decode_axml(raw)
        if decoded:
            return decoded
    if name.endswith(".plist") and raw.startswith(b"bplist"):
        try:
            obj = plistlib.loads(raw)
            return plistlib.dumps(obj, fmt=plistlib.FMT_XML).decode("utf-8", errors="ignore")
        except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError):
            pass
    return raw.decode("utf-8", errors="ignore")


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

    has_apk_signature = False
    has_ssl_pinning = False
    has_integrity_check = False

    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if APK_SIG_ENTRY_RE.search(name):
                has_apk_signature = True

            # 1a. Sensitive files bundled inside APK / IPA
            if SENSITIVE_BUNDLE_FILES.search(name):
                if name.lower().endswith(".map"):
                    findings.append(
                        Finding(
                            rule_id="MOBILE-SOURCE-MAP-EXPOSED",
                            severity="MEDIUM",
                            file=f"{archive_path.name}!/{name}",
                            line=1,
                            cwe="CWE-540",
                            title=f"Source map exposed inside {kind.upper()}: {Path(name).name}",
                            message=f"'{name}' exposes original unobfuscated source code, making reverse engineering and cracking much easier.",
                            fix="Exclude all *.map source maps from release mobile builds and upload them privately to crash reporting only.",
                            snippet=name[:180],
                            source="mobile-archive",
                        )
                    )
                else:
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
                            fix="Exclude secrets, keystores, .env files, and certificates from release mobile builds.",
                            snippet=name[:180],
                            source="mobile-archive",
                        )
                    )

            # 1b. Unencrypted embedded database assets
            if EMBEDDED_DB_FILES.search(name):
                findings.append(
                    Finding(
                        rule_id="MOBILE-EMBEDDED-DATABASE",
                        severity="MEDIUM",
                        file=f"{archive_path.name}!/{name}",
                        line=1,
                        cwe="CWE-312",
                        title=f"Embedded database asset found inside {kind.upper()}: {Path(name).name}",
                        message=f"Database '{name}' can be extracted directly by unzipping the {kind.upper()}.",
                        fix="Do not ship sensitive data in unencrypted bundled DBs; use SQLCipher or fetch protected data from authenticated APIs.",
                        snippet=name[:180],
                        source="mobile-archive",
                    )
                )

            # 1b-ii. Debug symbol artifacts (gifts to Ghidra / native reverse engineering)
            if DEBUG_SYMBOL_FILES.search(name):
                findings.append(
                    Finding(
                        rule_id="MOBILE-NATIVE-DEBUG-SYMBOLS",
                        severity="MEDIUM",
                        file=f"{archive_path.name}!/{name}",
                        line=1,
                        cwe="CWE-215",
                        title=f"Native debug symbol artifact bundled inside {kind.upper()}: {Path(name).name}",
                        message=f"'{name}' makes native binary reverse engineering (e.g. Ghidra) significantly easier.",
                        fix="Strip debug symbols from release binaries and store symbol files privately for crash symbolication only.",
                        snippet=name[:180],
                        source="mobile-archive",
                    )
                )

            # 1c. Plaintext React Native JS bundle (not Hermes bytecode)
            if PLAIN_JS_BUNDLE_FILES.search(name):
                findings.append(
                    Finding(
                        rule_id="MOBILE-UNOBFUSCATED-BUNDLE",
                        severity="MEDIUM",
                        file=f"{archive_path.name}!/{name}",
                        line=1,
                        cwe="CWE-656",
                        title=f"Plaintext JS bundle packaged inside {kind.upper()}: {Path(name).name}",
                        message="Uncompiled JS bundles make business logic, API endpoints, and bypass targets trivial to inspect and patch.",
                        fix="Enable Hermes bytecode compilation and minify/obfuscate release bundles; verify all critical logic server-side.",
                        snippet=name[:180],
                        source="mobile-archive",
                    )
                )

            # 1d. Sensitive config / license / entitlement assets
            if SENSITIVE_ASSET_CONFIG_FILES.search(name):
                findings.append(
                    Finding(
                        rule_id="MOBILE-SENSITIVE-ASSET-EXPOSED",
                        severity="LOW",
                        file=f"{archive_path.name}!/{name}",
                        line=1,
                        cwe="CWE-200",
                        title=f"Config or entitlement asset bundled inside {kind.upper()}: {Path(name).name}",
                        message=f"Verify '{name}' contains no admin/secret keys, private endpoints, or bypassable client-only license rules.",
                        fix="Move sensitive configs, pricing, and entitlement checks server-side and verify asset integrity (SHA-256/HMAC).",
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
            text = _decode_archive_entry(name, raw)

            if not has_ssl_pinning and SSL_PINNING_SIGNAL_RE.search(text):
                has_ssl_pinning = True
            if not has_integrity_check and INTEGRITY_SIGNAL_RE.search(text):
                has_integrity_check = True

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
                            snippet=f"{label} ...[REDACTED]",
                            source="mobile-archive",
                        )
                    )

            # 2b. Android strings.xml secret keys (classic jadx / Apktool / androguard leak)
            if name.lower().endswith("strings.xml"):
                for m_str in STRINGS_SECRET_RE.finditer(text):
                    key_name, val = m_str.group(1), m_str.group(2)
                    if any(tok in val.upper() for tok in ("EXAMPLE", "PLACEHOLDER", "YOUR_", "CHANGEME", "@STRING/")):
                        continue
                    line_no = text.count("\n", 0, m_str.start()) + 1
                    findings.append(
                        Finding(
                            rule_id="MOBILE-ANDROID-STRINGS-SECRET",
                            severity="HIGH",
                            file=f"{archive_path.name}!/{name}",
                            line=line_no,
                            cwe="CWE-798",
                            title=f"Possible secret stored in Android resource string '{key_name}'",
                            message=f"Resource strings in '{name}' are trivially readable with jadx, Apktool, or androguard.",
                            fix="Remove secrets from strings.xml, rotate the exposed value, and move secret-bearing calls to an authenticated backend.",
                            snippet=f'<string name="{key_name}">[REDACTED]</string>',
                            source="mobile-archive",
                        )
                    )

            # 3. Mobile config security flags inside archive
            for rule_id, sev, cwe, title, fix, pat in MOBILE_SOURCE_RULES:
                m_flag = pat.search(text)
                if m_flag:
                    # Skip <certificates src="user" /> when safely scoped inside <debug-overrides>
                    if rule_id == "MOBILE-NETWORK-USER-CA":
                        before = text[: m_flag.start()].lower()
                        if before.rfind("<debug-overrides") > before.rfind("</debug-overrides"):
                            continue
                    line_no = text.count("\n", 0, m_flag.start()) + 1
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=sev,
                            file=f"{archive_path.name}!/{name}",
                            line=line_no,
                            cwe=cwe,
                            title=title,
                            message=f"Detected {rule_id} inside packaged {kind.upper()} file '{name}'.",
                            fix=fix,
                            snippet=name[:180],
                            source="mobile-archive",
                        )
                    )

    # 4. Package-level anti-tamper & anti-bypass hardening advisories
    if kind == "apk" and not has_apk_signature:
        findings.append(
            Finding(
                rule_id="MOBILE-UNSIGNED-APK",
                severity="HIGH",
                file=archive_path.name,
                line=1,
                cwe="CWE-347",
                title="APK is missing META-INF signing certificate entry",
                message="No META-INF/*.RSA/*.DSA/*.EC signature file was found. Unsigned or stripped APKs cannot protect against repackaging.",
                fix="Sign release APKs with a production keystore (APK Signature Scheme v2/v3) and verify the signing certificate hash at runtime & server-side.",
                snippet="missing META-INF signature",
                source="mobile-archive",
            )
        )
    if not has_ssl_pinning:
        findings.append(
            Finding(
                rule_id="MOBILE-MISSING-SSL-PINNING",
                severity="MEDIUM",
                file=archive_path.name,
                line=1,
                cwe="CWE-295",
                title=f"No TLS certificate pinning signals detected in {kind.upper()}",
                message="Without certificate/SPKI pinning, attackers can intercept and tamper with API traffic using proxy tools (Burp/mitmproxy).",
                fix="Implement SPKI/certificate pinning (with backup pin) for your API domains in network_security_config.xml / OkHttp / TrustKit / SecurityContext.",
                snippet="no pinning signal",
                source="mobile-archive",
            )
        )
    if not has_integrity_check:
        findings.append(
            Finding(
                rule_id="MOBILE-MISSING-INTEGRITY-CHECK",
                severity="LOW",
                file=archive_path.name,
                line=1,
                cwe="CWE-354",
                title=f"No app integrity or anti-tamper signals detected in {kind.upper()}",
                message="No Play Integrity / App Attest / DeviceCheck / root-jailbreak / debugger detection signals were found.",
                fix="Add server-verified Play Integrity (Android) or App Attest/DeviceCheck (iOS) plus layered anti-tamper checks before sensitive actions.",
                snippet="no integrity/anti-tamper signal",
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
