from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

IGNORE_MARKER = "vibecodesecurity-ignore"

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Stripe Live Key", "CRITICAL", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("Stripe Restricted Key", "CRITICAL", re.compile(r"\brk_live_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", "CRITICAL", re.compile(r"\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b")),
    ("GitLab Personal Access Token", "CRITICAL", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API Key", "CRITICAL", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}\b")),
    ("OpenAI API Key", "CRITICAL", re.compile(r"\bsk-[A-Za-z0-9]{40,}\b")),
    ("HuggingFace Token", "HIGH", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("SendGrid API Key", "CRITICAL", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    ("Resend API Key", "CRITICAL", re.compile(r"\bre_[A-Za-z0-9]{24,}\b")),
    ("Telegram Bot Token", "CRITICAL", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("Slack Webhook URL", "HIGH", re.compile(r"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+")),
    ("Discord Webhook URL", "HIGH", re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}")),
    ("Google API Key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack Token", "HIGH", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("Private Key Block", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

L1_TAINT_RE = re.compile(
    r"(\$request->|\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|request\(\)->|input\(|"
    r"req\.body|req\.query|req\.params|request\.args|request\.form|request\.json)",
    re.IGNORECASE,
)

DECL_SKIP_RE = re.compile(r"\bfunction\s+(?:shell_exec|passthru|system|pcntl_exec|unserialize|eval)\s*\(")

SQL_RAW_PHP_RE = re.compile(
    r"(?:DB::raw|whereRaw|selectRaw|orderByRaw|havingRaw|DB::statement|DB::unprepared)\s*\(\s*\"[^\"]*\$[a-zA-Z_]"
)
SQL_TEMPLATE_JS_RE = re.compile(
    r"(?:query|execute)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{",
    re.IGNORECASE,
)

CODE_RULES: list[tuple[str, str, str, str, str, re.Pattern[str]]] = [
    (
        "COMMAND-INJECTION",
        "HIGH",
        "CWE-78",
        "Shell execution call requires input validation review",
        "Pass an argument array (no shell string interpolation) and validate all dynamic arguments against an allowlist.",
        re.compile(r"(?<![:>a-zA-Z0-9_])(?:shell_exec|passthru|system|pcntl_exec)\s*\("),
    ),
    (
        "INSECURE-DESERIALIZATION",
        "HIGH",
        "CWE-502",
        "Unsafe deserialization or dynamic eval call",
        "Avoid unserialize()/eval()/new Function(); use JSON parsing with strict schema validation.",  # vibecodesecurity-ignore
        re.compile(r"(?<![:>a-zA-Z0-9_])(?:unserialize|eval)\s*\(|new\s+Function\s*\("),
    ),
    (
        "XSS",
        "MEDIUM",
        "CWE-79",
        "Direct HTML injection sink",  # vibecodesecurity-ignore
        "Prefer framework auto-escaping. If HTML is required, sanitize strictly with an allowlist sanitizer.",
        re.compile(r"dangerouslySetInnerHTML|\.outerHTML\s*=|document\.write\s*\("),  # vibecodesecurity-ignore
    ),
    (
        "TLS-VERIFICATION-DISABLED",
        "HIGH",
        "CWE-295",
        "TLS certificate verification appears disabled",
        "Remove withoutVerifying() / verify=false / CURLOPT_SSL_VERIFYPEER=false in production.",  # vibecodesecurity-ignore
        re.compile(r"withoutVerifying\s*\(|CURLOPT_SSL_VERIFYPEER\s*=>\s*false|['\"]verify['\"]\s*=>\s*false"),
    ),
    (
        "WEAK-PASSWORD-HASHING",
        "MEDIUM",
        "CWE-328",
        "Weak hash function detected (md5/sha1)",
        "Use Argon2id/bcrypt for passwords and SHA-256/HMAC-SHA-256 for integrity tokens.",
        re.compile(r"\b(?:md5|sha1)\s*\(\s*\$(?:pass|pwd|password|token|secret)", re.IGNORECASE),
    ),
    (
        "OPEN-REDIRECT",
        "MEDIUM",
        "CWE-601",
        "External redirect requires URL allowlist review",
        "Validate scheme (https://) and host against an explicit allowlist before redirecting.",
        re.compile(r"redirect\s*\(\s*\)\s*->\s*away\s*\("),
    ),
    (
        "MASS-ASSIGNMENT",
        "LOW",
        "CWE-915",
        "Model uses empty $guarded = []",
        "Ensure controllers always pass validated allowlisted arrays to create()/update()/fill(), or define explicit $fillable.",
        re.compile(r"protected\s+\$guarded\s*=\s*\[\s*\]"),
    ),
    (
        "EXPRESS-MISSING-HELMET-OR-CORS",
        "MEDIUM",
        "CWE-942",
        "Wildcard CORS configuration detected",
        "Restrict CORS origins to an explicit allowlist instead of '*'.",
        re.compile(r"Access-Control-Allow-Origin['\"]?\s*[,:=]\s*['\"]\*['\"]|origin\s*:\s*['\"]\*['\"]"),
    ),
    (
        "COMMAND-INJECTION",
        "HIGH",
        "CWE-78",
        "Python subprocess executed with shell=True",
        "Pass an argument list with shell=False instead of invoking a shell.",
        re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^\n]*shell\s*=\s*True"),
    ),
    (
        "INSECURE-DESERIALIZATION",
        "HIGH",
        "CWE-502",
        "Unsafe Python pickle deserialization",
        "Never unpickle untrusted data; use JSON with schema validation.",
        re.compile(r"\bpickle\.loads?\s*\("),
    ),
    (
        "INSECURE-DESERIALIZATION",
        "HIGH",
        "CWE-502",
        "Unsafe YAML load without SafeLoader",
        "Use yaml.safe_load() instead of yaml.load() to prevent arbitrary code execution.",  # vibecodesecurity-ignore
        re.compile(r"\byaml\.load\s*\((?![^\n]*SafeLoader)"),
    ),
    (
        "COMMAND-INJECTION",
        "HIGH",
        "CWE-78",
        "Go exec.Command invokes shell interpreter",
        "Pass the binary and arguments directly to exec.Command() instead of wrapping with sh -c.",
        re.compile(r"exec\.Command\s*\(\s*['\"](?:/bin/)?(?:ba)?sh['\"]\s*,\s*['\"]-c['\"]"),
    ),
    (
        "SQL-INJECTION",
        "HIGH",
        "CWE-89",
        "Potential Python/Go SQL string formatting",
        "Use parameterized query placeholders (%s, ?, $1) instead of f-strings or fmt.Sprintf.",
        re.compile(
            r"(?:execute\s*\(\s*f['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{|"
            r"fmt\.Sprintf\s*\(\s*['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*%[sv])",
            re.IGNORECASE,
        ),
    ),
    (
        "JWT-NONE-ALGORITHM",
        "CRITICAL",
        "CWE-347",
        "JWT decoded without signature verification or with 'none' algorithm",
        "Use jwt.verify() with an explicit algorithm allowlist (e.g. ['HS256'] or ['RS256']) — never jwt.decode() for auth.",  # vibecodesecurity-ignore
        re.compile(
            r"(?:\bjwt\.decode\s*\(|algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]|verify_signature['\"]?\s*[:=]\s*False)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSRF",
        "HIGH",
        "CWE-918",
        "Outbound HTTP request uses direct untrusted input URL",
        "Validate URL scheme (https), enforce a host allowlist, block private/loopback IP ranges, and disable redirects.",
        re.compile(
            r"(?:fetch|axios\.(?:get|post)|Http::(?:get|post)|requests\.(?:get|post)|http\.Get|curl_init)"
            r"\s*\(\s*(?:req\.(?:body|query|params)|\$request->|\$_GET|\$_POST|request\.(?:args|json|form))",
            re.IGNORECASE,
        ),
    ),
    (
        "PATH-TRAVERSAL",
        "HIGH",
        "CWE-22",
        "File access uses direct untrusted input path",
        "Reject path separators/.. segments, resolve canonical path, and assert it stays inside the intended base directory.",
        re.compile(
            r"(?:fs\.readFile|readFileSync|sendFile|file_get_contents|readfile|open|Storage::download)"
            r"\s*\(\s*(?:req\.(?:body|query|params)|\$request->|\$_GET|\$_POST|request\.(?:args|form))",
            re.IGNORECASE,
        ),
    ),
    (
        "WEAK-RANDOMNESS",
        "MEDIUM",
        "CWE-338",
        "Non-cryptographic PRNG used for security-sensitive value",
        "Use crypto.randomBytes()/randomInt() (JS), random_bytes()/random_int() (PHP), secrets (Python), or crypto/rand (Go).",
        re.compile(
            r"\b(?:token|otp|code|secret|password|nonce|api[_-]?key|reset[_-]?code)\b[^\n=]{0,20}=\s*"
            r"[^\n;]*\b(?:Math\.random|random\.random|mt_rand|rand)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "INSECURE-COOKIE",
        "MEDIUM",
        "CWE-1004",
        "Cookie explicitly disables HttpOnly protection",
        "Keep httpOnly: true on session and auth cookies so XSS cannot steal them.",
        re.compile(r"\bhttpOnly['\"]?\s*[:=]\s*false\b", re.IGNORECASE),
    ),
    (
        "OPEN-REDIRECT",
        "MEDIUM",
        "CWE-601",
        "Redirect target uses untrusted request input",
        "Allowlist redirect hosts or restrict to relative internal paths starting with '/'.",
        re.compile(
            r"(?:res\.redirect|redirect)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form))",
            re.IGNORECASE,
        ),
    ),
    (
        "PROTOTYPE-POLLUTION",
        "HIGH",
        "CWE-1321",
        "Object merge/assign directly copies untrusted request body",
        "Pick an explicit allowlist of schema-validated fields before assigning or merging.",
        re.compile(r"(?:Object\.assign|_\.merge|deepmerge)\s*\([^,\n]+,\s*req\.body\b"),
    ),
    (
        "UNRESTRICTED-FILE-UPLOAD",
        "HIGH",
        "CWE-434",
        "Raw upload moved or named directly from client filename",
        "Validate real MIME type/size, generate a random filename server-side, and store outside the public web root.",
        re.compile(r"\bmove_uploaded_file\s*\("),
    ),
    (
        "WEAK-CRYPTO",
        "HIGH",
        "CWE-327",
        "Weak cipher or insecure ECB mode detected",
        "Use authenticated encryption (AES-256-GCM or ChaCha20-Poly1305) instead of DES, RC4, or ECB mode.",  # vibecodesecurity-ignore
        re.compile(r"\b(?:aes-(?:128|192|256)-ecb|DES-CBC|RC4|DESede)\b|Cipher\.getInstance\s*\(\s*['\"](?:AES|DES)['\"]", re.IGNORECASE),  # vibecodesecurity-ignore
    ),
    (
        "TLS-VERIFICATION-DISABLED",
        "HIGH",
        "CWE-295",
        "TLS/SSH verification disabled (rejectUnauthorized/InsecureSkipVerify/StrictHostKeyChecking)",
        "Re-enable TLS certificate and SSH host key verification in production.",
        re.compile(r"(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|StrictHostKeyChecking\s*=\s*no)", re.IGNORECASE),
    ),
    (
        "CSRF",
        "HIGH",
        "CWE-352",
        "CSRF protection explicitly disabled on handler",
        "Keep CSRF protection enabled on state-changing browser routes; if webhook-only, verify HMAC signatures.",
        re.compile(r"(?:@csrf_exempt|csrf\s*:\s*false|verify_csrf\s*[:=]\s*false)", re.IGNORECASE),  # vibecodesecurity-ignore
    ),
    (
        "XXE",
        "HIGH",
        "CWE-611",
        "XML parser allows external entity expansion (XXE)",
        "Disable external entities / DTD processing (avoid LIBXML_NOENT and resolve_entities=True).",  # vibecodesecurity-ignore
        re.compile(r"\b(?:LIBXML_NOENT|resolve_entities\s*=\s*True)\b"),  # vibecodesecurity-ignore
    ),
    (
        "SENSITIVE-DATA-IN-LOGS",
        "MEDIUM",
        "CWE-532",
        "Possible secret, token, or password written to logs",
        "Never log passwords, tokens, secrets, or card numbers; mask or omit sensitive fields before logging.",
        re.compile(
            r"(?:console\.log|logger\.(?:info|debug|warn|error)|Log::(?:info|debug|warning|error))"
            r"\s*\([^\n]*(?:\bpassword\b|\bpasswd\b|\bsecret\b|\bapi[_-]?key\b|\baccess_token\b|\bcvv\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "HARDCODED-SECRET",
        "CRITICAL",
        "CWE-798",
        "Hardcoded database/cache credentials inside connection URI",
        "Move the connection URI to environment variables and rotate the embedded password.",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/@\s'\"`]+:[^@\s'\"`]{4,}@"),
    ),
    (
        "MASS-ASSIGNMENT",
        "HIGH",
        "CWE-915",
        "Ruby on Rails params.permit! allows unrestricted mass assignment",  # vibecodesecurity-ignore
        "Explicitly allowlist permitted attributes using params.require(:model).permit(:field1, :field2).",
        re.compile(r"\bparams\.permit!"),
    ),
    (
        "INSECURE-DESERIALIZATION",
        "HIGH",
        "CWE-502",
        "Unsafe Ruby Marshal.load deserialization",
        "Avoid Marshal.load on untrusted data; use JSON.parse with strict schema validation.",
        re.compile(r"\bMarshal\.load\s*\("),
    ),
    (
        "COMMAND-INJECTION",
        "HIGH",
        "CWE-78",
        "Java Runtime.exec called with potentially dynamic command string",
        "Use ProcessBuilder with a discrete argument list and allowlist all dynamic arguments.",
        re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\("),
    ),
    (
        "INSECURE-DESERIALIZATION",
        "HIGH",
        "CWE-502",
        "Unsafe Java ObjectInputStream deserialization",
        "Avoid ObjectInputStream.readObject() on untrusted input; use JSON/Protobuf with strict typing or ObjectInputFilter.",
        re.compile(r"\bnew\s+ObjectInputStream\s*\("),
    ),
    (
        "SSTI",
        "CRITICAL",
        "CWE-1336",
        "Potential Server-Side Template Injection (SSTI)",
        "Never pass untrusted input as a template string; render static template files with escaped context variables.",
        re.compile(
            r"(?:\brender_template_string\s*\(|"
            r"\b(?:ejs|pug)\.render\s*\(\s*(?:req\.|user|input|body|template)|"
            r"->createTemplate\s*\(\s*(?:\$request->|\$_GET|\$_POST))"
        ),
    ),
    (
        "NOSQL-INJECTION",
        "HIGH",
        "CWE-943",
        "Potential NoSQL injection (raw request body or $where operator)",
        "Validate query fields against an explicit schema (reject $-prefixed operators) and never pass raw req.body into find()/findOne().",
        re.compile(
            r"(?:\.(?:find|findOne|findOneAndUpdate|deleteOne|deleteMany|updateOne)\s*\(\s*req\.(?:body|query)\b|"
            r"['\"]\$where['\"]\s*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "LDAP-INJECTION",
        "HIGH",
        "CWE-90",
        "Potential LDAP injection from untrusted input",
        "Escape LDAP filter special characters (ldap_escape / escape_filter_chars) or use parameterized LDAP bindings.",
        re.compile(
            r"\bldap_search\s*\([^\n]*(?:\$_GET|\$_POST|\$_REQUEST|\$request->)|"
            r"\bsearch_s\s*\([^\n]*(?:request\.args|request\.form|f['\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "XPATH-INJECTION",
        "HIGH",
        "CWE-643",
        "Potential XPath injection from dynamic user input",
        "Use parameterized XPath variables or strict allowlist validation before querying XML documents.",
        re.compile(
            r"\b(?:xpath|->xpath)\s*\([^\n]*(?:\$_GET|\$_POST|\$request->|req\.(?:query|body)|f['\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "CRLF-INJECTION",
        "HIGH",
        "CWE-93",
        "HTTP header constructed directly from untrusted input (CRLF / Header Injection)",
        "Reject CR/LF characters (\\r, \\n) and allowlist redirect targets or header values.",
        re.compile(
            r"\bheader\s*\([^\n]*(?:\$_GET|\$_POST|\$_REQUEST|\$request->)|"
            r"\b(?:res\.setHeader|res\.header)\s*\([^,\n]+,\s*req\.(?:query|body|params)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "REDOS",
        "MEDIUM",
        "CWE-1333",
        "Dynamic RegExp compiled directly from untrusted input (ReDoS risk)",
        "Escape regex metacharacters or use plain string matching (includes/indexOf) instead of compiling user input as RegExp.",
        re.compile(
            r"\b(?:new\s+RegExp|re\.compile)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form)|\$request->)",
            re.IGNORECASE,
        ),
    ),
    (
        "LFI-RFI",
        "CRITICAL",
        "CWE-98",
        "PHP file include/require uses untrusted request input (LFI/RFI)",
        "Never pass user input into include()/require(); map allowed keys through an explicit server-side allowlist.",
        re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?\s*(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$request->)"),
    ),
    (
        "ZIP-SLIP",
        "HIGH",
        "CWE-22",
        "Archive extraction may be vulnerable to Zip Slip path traversal",
        "Verify every member's resolved destination path stays strictly inside the target extraction directory before extracting.",
        re.compile(r"(?:\bextractall\s*\(|\bextractAllTo\s*\()"),
    ),
    (
        "TIMING-ATTACK",
        "MEDIUM",
        "CWE-208",
        "Possible non-constant-time comparison of secret/HMAC/signature",
        "Use hash_equals() (PHP), crypto.timingSafeEqual() (Node.js), or hmac.compare_digest() (Python).",
        re.compile(
            r"\b(?:signature|expected_sig|hmac|webhook_secret|api_secret)\b\s*(?:===?|!==?)\s*\$?[a-zA-Z_]",
            re.IGNORECASE,
        ),
    ),
    (
        "CLICKJACKING",
        "LOW",
        "CWE-1021",
        "Frame protection explicitly disabled (clickjacking risk)",
        "Remove ALLOWALL / frameguard: false and set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",  # vibecodesecurity-ignore
        re.compile(r"(?:X-Frame-Options['\"]?\s*[:,=]\s*['\"]ALLOWALL['\"]|frameguard\s*:\s*false)", re.IGNORECASE),
    ),
]

ENV_SECURE_COOKIE_FALSE = re.compile(r"^\s*SESSION_SECURE_COOKIE\s*=\s*false\b", re.IGNORECASE)
HMAC_CONFIG_RE = re.compile(r"hash_hmac\s*\([^\n;]*?config\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
HMAC_GUARD_RE = re.compile(r"(!==\s*['\"]['\"]|!=\s*['\"]['\"]|filled\s*\(|empty\s*\(|if\s*\(\s*!\s*\$[a-zA-Z_])")


def _is_ignored(lines: list[str], idx: int) -> bool:
    current = lines[idx - 1]
    prev = lines[idx - 2] if idx >= 2 else ""
    return IGNORE_MARKER in current or IGNORE_MARKER in prev


def redact_secret_snippet(text: str, match: re.Match[str]) -> str:
    """Replace the matched secret value so reports never leak raw credentials."""
    secret = match.group(0)
    if "://" in secret and "@" in secret:
        masked = re.sub(r"(://[^:/@\s]+:)[^@\s]+(@)", r"\1[REDACTED]\2", secret)
    elif len(secret) > 8:
        masked = f"{secret[:4]}...[REDACTED]"
    else:
        masked = "[REDACTED]"
    redacted = text[: match.start()] + masked + text[match.end() :]
    return redacted.strip()[:180]


def scan_file_sinks(target: Path, path: Path, content: str | None = None) -> list[Finding]:
    rel = path.relative_to(target).as_posix()
    if rel.startswith(("tests/", "docs/", "rules/", "benchmarks/", "fixtures/")) or rel == "scripts/benchmark.py":
        return []
    is_example_env = path.name in {".env.example", ".env.sample", ".env.template"}
    is_code = path.suffix.lower() in {".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".cs", ".rb", ".java"}
    if not (is_code or is_example_env or path.suffix.lower() in {".yaml", ".yml", ".json", ".ini", ".conf"}):
        return []

    if content is None:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    lines = content.splitlines()

    findings: list[Finding] = []
    in_block_comment = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block_comment = True
            continue
        if stripped.startswith(("//", "#", "*")):
            continue
        if _is_ignored(lines, idx):
            continue

        # 1. Example env hardening checks
        if is_example_env:
            if ENV_SECURE_COOKIE_FALSE.search(line):
                findings.append(
                    Finding(
                        rule_id="AUTH-SESSION-LIFECYCLE",
                        severity="LOW",
                        file=rel,
                        line=idx,
                        cwe="CWE-614",
                        title="SESSION_SECURE_COOKIE=false in env template",
                        message="Ensure production sets SESSION_SECURE_COOKIE=true so session cookies always carry the Secure flag.",
                        fix="Set SESSION_SECURE_COOKIE=true in production .env and document it in deployment checks.",
                        snippet=stripped[:180],
                    )
                )
            continue

        # 2. Hardcoded secrets (skip obvious placeholders)
        if not any(tok in line.upper() for tok in ("EXAMPLE", "PLACEHOLDER", "YOUR_", "CHANGEME")):
            for label, sev, pat in SECRET_PATTERNS:
                m_sec = pat.search(line)
                if m_sec:
                    findings.append(
                        Finding(
                            rule_id="HARDCODED-SECRET",
                            severity=sev,
                            file=rel,
                            line=idx,
                            cwe="CWE-798",
                            title=f"Possible hardcoded secret: {label}",
                            message=f"Detected pattern matching {label} in source code.",
                            fix="Move secret to environment variables / secret manager and rotate immediately if real.",
                            snippet=redact_secret_snippet(line, m_sec),
                        )
                    )

        if not is_code:
            continue

        # 3. Taint-aware SQL injection rules
        if SQL_RAW_PHP_RE.search(line) or SQL_TEMPLATE_JS_RE.search(line):
            near_ctx = "\n".join(lines[max(0, idx - 4) : idx])
            is_tainted = bool(L1_TAINT_RE.search(near_ctx))
            findings.append(
                Finding(
                    rule_id="SQL-INJECTION",
                    severity="HIGH" if is_tainted else "INFO",
                    file=rel,
                    line=idx,
                    cwe="CWE-89",
                    title=(
                        "SQL interpolation near untrusted input (L1)"
                        if is_tainted
                        else "Raw SQL string interpolation (verify variable is internal/allowlisted)"
                    ),
                    message=(
                        f"Dynamic SQL interpolation in {rel}:{idx}. "
                        + (
                            "Untrusted request input appears nearby."
                            if is_tainted
                            else "No direct L1 source found nearby; downgraded to INFO for manual verification."
                        )
                    ),
                    fix="Use bound parameters (? / $1 placeholders) instead of interpolating variables into SQL.",
                    snippet=stripped[:180],
                )
            )

        # 4. General code sink rules (skip function/method declarations)
        is_decl = bool(DECL_SKIP_RE.search(line))
        for rule_id, sev, cwe, title, fix, pat in CODE_RULES:
            if is_decl and rule_id in {"COMMAND-INJECTION", "INSECURE-DESERIALIZATION"}:
                continue
            m_rule = pat.search(line)
            if m_rule:
                snip = redact_secret_snippet(line, m_rule) if rule_id == "HARDCODED-SECRET" else stripped[:180]
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        file=rel,
                        line=idx,
                        cwe=cwe,
                        title=title,
                        message=f"Static sink match in {rel}:{idx} — verify L1 untrusted data flow and protections.",
                        fix=fix,
                        snippet=snip,
                    )
                )

        # 5. Empty-secret HMAC check (PHP) with wider function-local guard search
        if path.suffix.lower() == ".php":
            m = HMAC_CONFIG_RE.search(line)
            if m:
                if m.group(1) == "app.key":
                    continue
                ctx = "\n".join(lines[max(0, idx - 12) : idx])
                if not HMAC_GUARD_RE.search(ctx):
                    findings.append(
                        Finding(
                            rule_id="BROKEN-ACCESS-CONTROL",
                            severity="LOW",
                            file=rel,
                            line=idx,
                            cwe="CWE-347",
                            title="HMAC uses config secret without non-empty guard",
                            message=f"hash_hmac() reads config('{m.group(1)}') without checking that the secret is non-empty.",
                            fix="Store secret in $secret and guard with $secret !== '' before hash_equals(hash_hmac(...), ...).",
                            snippet=stripped[:180],
                        )
                    )

    return findings
