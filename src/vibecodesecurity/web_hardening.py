from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

# --- Server-Side Verification & Backend Hardening ---
CLIENT_TRUSTED_FIELD_RE = re.compile(
    r"(?:->(?:create|update|fill|forceFill)|\.create|\.update|\.insert|\.findOneAndUpdate)\s*\([^;\n]*"
    r"(?:req\.body|request\.json|\$request->all\(\)|\$request->input\([^)]*"
    r"(?:price|amount|total|discount|role|is_admin|isAdmin|balance|status)['\"]?)",
    re.IGNORECASE,
)

CLIENT_ASSIGN_PRIV_RE = re.compile(
    r"(?:\$?\w+->|\w+\.)(?:price|amount|total|discount|balance|role|is_admin|isAdmin)\s*=\s*"
    r"(?:req\.body|request\.(?:json|form|data)|\$request->(?:input|get|post)|\$_POST)",
    re.IGNORECASE,
)

WEBHOOK_FILE_RE = re.compile(r"(?:webhook|webhooks)(?:\.|/|_|-)", re.IGNORECASE)
WEBHOOK_VERIFY_RE = re.compile(
    r"(?:hash_equals|hash_hmac|timingSafeEqual|constructEvent|verifySignature|"
    r"hmac\.compare_digest|verifyWebhook|x-signature|stripe-signature|svix)",
    re.IGNORECASE,
)
WEBHOOK_HANDLER_RE = re.compile(r"(?:export\s+(?:async\s+)?function\s+POST|\.(?:post)\s*\(|def\s+\w*webhook|function\s+\w*webhook)", re.IGNORECASE)

AUTH_LIMIT_FILE_RE = re.compile(r"(?:auth|login|otp|forgot|reset[-_]?password|signin)(?:\.|/|_|-)", re.IGNORECASE)
RATE_LIMIT_SIGNAL_RE = re.compile(
    r"(?:throttle|RateLimiter|rateLimit|express-rate-limit|slowapi|@limiter|ratelimit|tooManyAttempts)",
    re.IGNORECASE,
)
AUTH_HANDLER_RE = re.compile(r"(?:function\s+(?:login|verifyOtp|sendOtp|forgot|reset)|export\s+(?:async\s+)?function\s+POST|@app\.post|@router\.post)", re.IGNORECASE)

BALANCE_STOCK_MUTATION_RE = re.compile(
    r"(?:->decrement\s*\(\s*['\"](?:balance|wallet|credit|stock|quantity|qty)['\"]|"
    r"->increment\s*\(\s*['\"](?:balance|wallet|credit)['\"]|"
    r"\.(?:balance|wallet|stock)\s*[-+]=)",
    re.IGNORECASE,
)
TX_LOCK_SIGNAL_RE = re.compile(
    r"(?:DB::transaction|lockForUpdate|sharedLock|FOR\s+UPDATE|\$transaction|withTransaction|"
    r"transaction\.atomic|beginTransaction|SELECT\s+[^;]*FOR\s+UPDATE|prisma\.\$transaction)",
    re.IGNORECASE,
)

GRAPHQL_INTROSPECTION_RE = re.compile(r"\bintrospection\s*:\s*true\b", re.IGNORECASE)
DEBUG_ALL_IFACES_RE = re.compile(
    r"(?:app\.run\s*\([^\n]*host\s*=\s*['\"]0\.0\.0\.0['\"][^\n]*debug\s*=\s*True|"
    r"uvicorn\.run\s*\([^\n]*host\s*=\s*['\"]0\.0\.0\.0['\"][^\n]*reload\s*=\s*True)",
    re.IGNORECASE,
)

# --- Frontend Security & Safe UX ---
TOKEN_STORAGE_RE = re.compile(
    r"\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*"
    r"(?:token|jwt|access|refresh|session|auth|secret|api[_-]?key)[^'\"]*['\"]",
    re.IGNORECASE,
)
TARGET_BLANK_RE = re.compile(r"<a\b(?![^>]*\brel\s*=\s*['\"][^'\"]*(?:noopener|noreferrer))[^>]*\btarget\s*=\s*['\"]_blank['\"]", re.IGNORECASE)
MIXED_CONTENT_RE = re.compile(
    r"<(?:script|iframe|link)\b[^>]*(?:src|href)\s*=\s*['\"]http://(?!localhost|127\.0\.0\.1|www\.w3\.org)",
    re.IGNORECASE,
)
FRONTEND_HTML_SINK_RE = re.compile(r"(?:\bv-html\s*=|\[innerHTML\]\s*=|\bbypassSecurityTrustHtml\s*\(|\.innerHTML\s*=)")
SANITIZER_SIGNAL_RE = re.compile(r"(?:DOMPurify|sanitizeHtml|bleach\.clean|escapeHtml)", re.IGNORECASE)
PUBLIC_ENV_SECRET_RE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*"
    r"(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|MASTER_KEY|PASSWORD|DB_URL|DATABASE_URL|API_SECRET)\b"
)
POSTMESSAGE_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")
CUSTOM_SANITIZER_CALL_RE = re.compile(
    r"(?:innerHTML|v-html|\[innerHTML\])\s*=\s*(?:[a-zA-Z0-9_$.]*\.)?(?:clean|sanitize|escape|purify)[a-zA-Z0-9_]*\s*\(",
    re.IGNORECASE,
)
FRONTEND_ASSET_OR_UI_RE = re.compile(
    r"(?:^|/)(?:assets|ssr|components|pages|resources/js|public)/",
    re.IGNORECASE,
)
INSECURE_WS_RE = re.compile(r"new\s+WebSocket\s*\(\s*['\"`]ws://(?!localhost|127\.0\.0\.1)", re.IGNORECASE)
COOKIE_INSECURE_FLAG_RE = re.compile(
    r"\b(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*False\b|"
    r"['\"]?secure['\"]?\s*[:=]\s*false\b",
    re.IGNORECASE,
)
UNBOUNDED_QUERY_RE = re.compile(r"(?:\b[A-Z][A-Za-z0-9_]*::all\s*\(\s*\)|\.findMany\s*\(\s*(?:\{\s*\})?\s*\)|\.find\s*\(\s*\{\s*\}\s*\))")
API_ROUTE_FILE_RE = re.compile(r"(?:^|/)(?:api|routes|controllers|Controllers|views|handlers)/", re.IGNORECASE)
PY_REQUESTS_CALL_RE = re.compile(r"\brequests\.(?:get|post|put|patch|delete)\s*\(")
PHP_HTTP_CALL_RE = re.compile(r"\bHttp::(?:get|post|put|patch|delete)\s*\(")

SKIP_PREFIXES = ("tests/", "docs/", "rules/", "benchmarks/", "fixtures/", "scripts/")


def scan_web_hardening(
    target: Path,
    path: Path,
    content: str | None = None,
    extra_sanitizers: list[str] | None = None,
) -> list[Finding]:
    """Detect server-side verification gaps, web deploy misconfigs, and frontend security/UX issues."""
    rel = path.relative_to(target).as_posix()
    if rel.startswith(SKIP_PREFIXES):
        return []
    name_lower = path.name.lower()
    ext = path.suffix.lower()
    is_deploy_cfg = name_lower in {"nginx.conf", "vercel.json", "netlify.toml", "_headers", ".htaccess", "caddyfile"}
    if not is_deploy_cfg and ext not in {".php", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".html", ".vue", ".svelte"}:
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
    file_has_tx = bool(TX_LOCK_SIGNAL_RE.search(content))
    file_has_sanitizer = bool(SANITIZER_SIGNAL_RE.search(content)) or bool(
        extra_sanitizers and any(s in content for s in extra_sanitizers)
    )
    is_frontend = ext in {".tsx", ".jsx", ".html", ".vue", ".svelte"} or rel.startswith(("src/components/", "components/", "pages/", "app/"))
    is_backend_code = (
        ext in {".php", ".ts", ".js", ".mjs", ".cjs", ".py", ".go"}
        and not FRONTEND_ASSET_OR_UI_RE.search(rel)
    )

    def _is_ignored(idx: int) -> bool:
        cur = lines[idx - 1]
        prev = lines[idx - 2] if idx >= 2 else ""
        return "vibecodesecurity-ignore" in cur or "vibecodesecurity-ignore" in prev

    # Deploy / web server config checks (nginx.conf, vercel.json, netlify.toml, _headers, .htaccess)
    if is_deploy_cfg:
        lower_content = content.lower()
        if name_lower == "nginx.conf":
            if "autoindex on" in lower_content:
                findings.append(
                    Finding(
                        rule_id="WEB-DIR-LISTING-ENABLED",
                        severity="MEDIUM",
                        file=rel,
                        line=1,
                        cwe="CWE-548",
                        title="Nginx directory listing enabled (autoindex on)",
                        message="Directory listing exposes internal files and backups to visitors.",
                        fix="Set `autoindex off;` in Nginx server/location blocks.",
                        snippet="autoindex on",
                        source="web-config",
                    )
                )
            if "server_tokens off" not in lower_content:
                findings.append(
                    Finding(
                        rule_id="WEB-SERVER-TOKENS-EXPOSED",
                        severity="LOW",
                        file=rel,
                        line=1,
                        cwe="CWE-200",
                        title="Nginx does not disable version banner (server_tokens off)",
                        message="Advertising exact Nginx version numbers helps attackers target known CVEs.",
                        fix="Add `server_tokens off;` inside the `http` or `server` block.",
                        snippet="missing server_tokens off",
                        source="web-config",
                    )
                )
        elif name_lower == ".htaccess" and re.search(r"options\s+[^\n]*\+indexes", lower_content):
            findings.append(
                Finding(
                    rule_id="WEB-DIR-LISTING-ENABLED",
                    severity="MEDIUM",
                    file=rel,
                    line=1,
                    cwe="CWE-548",
                    title="Apache directory listing enabled (Options +Indexes)",
                    message="Directory listing exposes internal files to visitors.",
                    fix="Replace with `Options -Indexes` in `.htaccess`.",
                    snippet="Options +Indexes",
                    source="web-config",
                )
            )
        if name_lower in {"nginx.conf", "vercel.json", "netlify.toml", "_headers"}:
            if "content-security-policy" not in lower_content:
                findings.append(
                    Finding(
                        rule_id="FRONTEND-MISSING-CSP-HEADER",
                        severity="INFO",
                        file=rel,
                        line=1,
                        cwe="CWE-693",
                        title=f"{path.name} does not define a Content-Security-Policy header",
                        message="Adding CSP, HSTS, X-Content-Type-Options, and Referrer-Policy significantly reduces XSS and clickjacking risk.",
                        fix=f"Add security response headers (CSP, HSTS, X-Content-Type-Options: nosniff, Referrer-Policy) in {path.name}.",
                        snippet="missing CSP header",
                        source="web-config",
                    )
                )
        return findings

    file_has_postmsg_origin = ".origin" in content

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "*", "/*", "<!--")) or _is_ignored(idx):
            continue

        # 1. Public frontend env var leaking backend secret
        if PUBLIC_ENV_SECRET_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-SECRET-ENV-PREFIX",
                    severity="CRITICAL",
                    file=rel,
                    line=idx,
                    cwe="CWE-798",
                    title="Backend secret exposed via public frontend env prefix",
                    message="Variables prefixed with NEXT_PUBLIC_/VITE_/REACT_APP_/NUXT_PUBLIC_ are bundled into client JavaScript.",
                    fix="Remove the public prefix, move the secret usage to a server-only API route/action, and rotate the secret.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 2. Client-trusted financial/privilege fields written server-side
        if is_backend_code and (CLIENT_TRUSTED_FIELD_RE.search(line) or CLIENT_ASSIGN_PRIV_RE.search(line)):
            findings.append(
                Finding(
                    rule_id="SERVER-CLIENT-TRUSTED-PRICE",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-602",
                    title="Server may trust client-supplied price, balance, status, or role",
                    message="Accepting sensitive business fields directly from request input lets attackers tamper with prices, discounts, or privileges.",
                    fix="Ignore client-supplied totals/roles/statuses; recompute prices and permissions strictly on the server from trusted DB records.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 3. Balance/stock mutation without DB transaction or lock in file
        if is_backend_code and not file_has_tx and BALANCE_STOCK_MUTATION_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SERVER-RACE-CONDITION-BALANCE",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-362",
                    title="Balance/stock update lacks transaction or row-level lock",
                    message="Concurrent requests can double-spend balances or oversell stock without a transaction + lockForUpdate()/FOR UPDATE.",
                    fix="Wrap balance/stock checks and deductions inside a DB transaction using lockForUpdate() / SELECT ... FOR UPDATE and an idempotency key.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 4. GraphQL introspection enabled in config
        if is_backend_code and GRAPHQL_INTROSPECTION_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SERVER-GRAPHQL-INTROSPECTION",
                    severity="MEDIUM",
                    file=rel,
                    line=idx,
                    cwe="CWE-200",
                    title="GraphQL introspection explicitly enabled",
                    message="Leaving GraphQL introspection enabled in production exposes the full API schema to attackers.",
                    fix="Disable introspection in production (introspection: process.env.NODE_ENV !== 'production').",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 5. Debug/reload server bound to 0.0.0.0
        if is_backend_code and DEBUG_ALL_IFACES_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SERVER-BIND-ALL-INTERFACES",
                    severity="LOW",
                    file=rel,
                    line=idx,
                    cwe="CWE-284",
                    title="Debug/reload server bound to 0.0.0.0",
                    message="Binding a debug-enabled server to 0.0.0.0 can expose interactive debuggers on the network.",
                    fix="Disable debug/reload in production and bind to 127.0.0.1 locally or run behind a reverse proxy.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 6. Auth token stored in localStorage / sessionStorage
        if TOKEN_STORAGE_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-TOKEN-IN-LOCALSTORAGE",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-922",
                    title="Auth token stored in browser Web Storage (localStorage/sessionStorage)",
                    message="Any XSS payload can read localStorage/sessionStorage and hijack user sessions silently.",
                    fix="Store session tokens in HttpOnly; Secure; SameSite=Lax/Strict cookies managed by the server.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 7. Unsanitized HTML sinks (Vue/Angular/DOM)
        if not file_has_sanitizer and FRONTEND_HTML_SINK_RE.search(line):
            uses_custom_sanitizer = bool(CUSTOM_SANITIZER_CALL_RE.search(line))
            findings.append(
                Finding(
                    rule_id="FRONTEND-INLINE-HTML-UNSANITIZED",
                    severity="MEDIUM" if uses_custom_sanitizer else "HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-79",
                    title=(
                        "HTML sink uses custom sanitizer helper (verify allowlist safety)"
                        if uses_custom_sanitizer
                        else "HTML injection sink without sanitizer in file"
                    ),
                    message=(
                        "Detected a custom clean*/sanitize*/escape*/purify* call on an HTML sink. Confirm it uses a strict allowlist (or add it to `sanitizers` in .vibecodesecurity.json)."
                        if uses_custom_sanitizer
                        else "Rendering raw HTML (innerHTML / v-html / bypassSecurityTrustHtml) without DOMPurify risks stored or reflected XSS."
                    ),
                    fix="Render plain text by default, or sanitize strictly with DOMPurify.sanitize() / a verified allowlist sanitizer.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 8. Mixed content HTTP external resource
        if MIXED_CONTENT_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-MIXED-CONTENT",
                    severity="MEDIUM",
                    file=rel,
                    line=idx,
                    cwe="CWE-319",
                    title="Insecure HTTP external asset loaded in frontend markup",
                    message="Loading scripts/iframes/stylesheets over plaintext HTTP allows MITM tampering.",
                    fix="Serve all external assets over HTTPS and enable upgrade-insecure-requests in CSP.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 9. Reverse tabnabbing (<a target="_blank"> missing rel="noopener")
        if is_frontend and TARGET_BLANK_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-REVERSE-TABNABBING",
                    severity="LOW",
                    file=rel,
                    line=idx,
                    cwe="CWE-1022",
                    title='External link with target="_blank" missing rel="noopener noreferrer"',
                    message="Opened tabs may retain window.opener access in older browsers or webviews.",
                    fix='Add rel="noopener noreferrer" to every <a target="_blank"> link.',
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 10. postMessage listener missing origin check
        if not file_has_postmsg_origin and POSTMESSAGE_LISTENER_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-POSTMESSAGE-NO-ORIGIN",
                    severity="HIGH",
                    file=rel,
                    line=idx,
                    cwe="CWE-346",
                    title="window message listener lacks event.origin validation",
                    message="Accepting postMessage events without checking event.origin lets malicious sites inject commands or steal data.",
                    fix="Always verify `if (event.origin !== 'https://trusted.example.com') return;` at the top of the message handler.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 11. Insecure WebSocket ws://
        if INSECURE_WS_RE.search(line):
            findings.append(
                Finding(
                    rule_id="FRONTEND-INSECURE-WEBSOCKET",
                    severity="MEDIUM",
                    file=rel,
                    line=idx,
                    cwe="CWE-319",
                    title="Plaintext WebSocket (ws://) connection detected",
                    message="Unencrypted ws:// traffic can be intercepted or modified in transit.",
                    fix="Use TLS-encrypted `wss://` in production.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 12. Insecure cookie/session Secure flag disabled
        if COOKIE_INSECURE_FLAG_RE.search(line) and "http" not in line.lower():
            findings.append(
                Finding(
                    rule_id="WEB-COOKIE-INSECURE-FLAG",
                    severity="MEDIUM",
                    file=rel,
                    line=idx,
                    cwe="CWE-614",
                    title="Session or CSRF cookie disables Secure flag",
                    message="Cookies without Secure can be transmitted over plaintext HTTP and hijacked.",
                    fix="Set `secure: true` / `SESSION_COOKIE_SECURE = True` / `CSRF_COOKIE_SECURE = True` in production.",
                    snippet=stripped[:180],
                    source="web-hardening",
                )
            )

        # 13. API4: Unbounded list query in API/controller files
        if is_backend_code and API_ROUTE_FILE_RE.search(rel) and UNBOUNDED_QUERY_RE.search(line):
            near = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)]).lower()
            if not any(tok in near for tok in ("limit", "take", "paginate", "per_page", "slice")):
                findings.append(
                    Finding(
                        rule_id="API-UNBOUNDED-QUERY",
                        severity="LOW",
                        file=rel,
                        line=idx,
                        cwe="CWE-770",
                        title="Unbounded list query in API/controller handler (API4)",
                        message="Returning all rows without pagination or a hard limit risks memory exhaustion and slow DoS.",
                        fix="Enforce server-side pagination with a strict maximum page size (e.g. paginate(25) / take: 50 / LIMIT).",
                        snippet=stripped[:180],
                        source="web-hardening",
                    )
                )

        # 14. API10: Outbound HTTP client missing explicit timeout
        if is_backend_code and (
            (ext == ".py" and PY_REQUESTS_CALL_RE.search(line))
            or (ext == ".php" and PHP_HTTP_CALL_RE.search(line))
        ):
            near_http = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 3)]).lower()
            if "timeout" not in near_http:
                findings.append(
                    Finding(
                        rule_id="API-OUTBOUND-NO-TIMEOUT",
                        severity="LOW",
                        file=rel,
                        line=idx,
                        cwe="CWE-400",
                        title="Outbound HTTP request has no explicit timeout (API10)",
                        message="Calling external APIs without a timeout can hang worker threads and cause cascading outages.",
                        fix="Specify a strict timeout (e.g. requests.get(..., timeout=5) or Http::timeout(5)->get(...)).",
                        snippet=stripped[:180],
                        source="web-hardening",
                    )
                )

    # File-level server checks: webhook signature & auth rate-limiting
    if is_backend_code and WEBHOOK_FILE_RE.search(rel) and WEBHOOK_HANDLER_RE.search(content) and not WEBHOOK_VERIFY_RE.search(content):
        findings.append(
            Finding(
                rule_id="SERVER-WEBHOOK-NO-SIGNATURE",
                severity="HIGH",
                file=rel,
                line=1,
                cwe="CWE-345",
                title="Webhook handler appears to lack signature verification",
                message=f"{rel} handles webhook requests without an obvious HMAC/signature verification check (timingSafeEqual, hash_equals, constructEvent).",
                fix="Verify webhook HMAC signature with a constant-time comparison and validate timestamp replay window before processing events.",
                snippet="missing webhook signature check",
                source="web-hardening",
            )
        )

    if is_backend_code and AUTH_LIMIT_FILE_RE.search(rel) and AUTH_HANDLER_RE.search(content) and not RATE_LIMIT_SIGNAL_RE.search(content):
        findings.append(
            Finding(
                rule_id="SERVER-MISSING-RATE-LIMIT",
                severity="MEDIUM",
                file=rel,
                line=1,
                cwe="CWE-307",
                title="Auth/OTP/password endpoint file lacks rate-limiting signals",
                message=f"{rel} handles authentication/OTP/password operations with no rate-limit or throttle check detected in the file.",
                fix="Apply IP + account-level rate limiting (and progressive backoff/lockout UX) to stop credential stuffing and OTP brute-forcing.",
                snippet="missing rate limit signal",
                source="web-hardening",
            )
        )

    # Next.js config CSP reminder
    if path.name.lower().startswith("next.config.") and "content-security-policy" not in content.lower():
        findings.append(
            Finding(
                rule_id="FRONTEND-MISSING-CSP-HEADER",
                severity="INFO",
                file=rel,
                line=1,
                cwe="CWE-693",
                title="Next.js config does not define a Content-Security-Policy header",
                message="Adding security headers (CSP, X-Content-Type-Options, Referrer-Policy, HSTS) reduces XSS and clickjacking impact.",
                fix="Define security headers in next.config `async headers()` or middleware.",
                snippet="missing CSP header",
                source="web-hardening",
            )
        )

    return findings
