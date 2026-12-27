"""Passive read-only website HTTP security header, cookie, and CORS checker (stdlib only)."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REQUIRED_HEADERS = [
    ("content-security-policy", "HIGH", "Missing Content-Security-Policy (CSP) header"),
    ("strict-transport-security", "HIGH", "Missing Strict-Transport-Security (HSTS) header"),
    ("x-content-type-options", "MEDIUM", "Missing X-Content-Type-Options: nosniff header"),
    ("referrer-policy", "LOW", "Missing Referrer-Policy header"),
]


def check_live_url(url: str, timeout: int = 10) -> dict[str, Any]:
    """Perform a passive GET request checking HTTPS, security headers, cookies, and CORS."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {"url": url, "error": "URL must start with http:// or https://"}

    findings: list[dict[str, str]] = []
    if parsed.scheme == "http":
        findings.append(
            {
                "rule_id": "WEB-NO-HTTPS",
                "severity": "HIGH",
                "title": "Target URL uses plaintext HTTP instead of HTTPS",
                "fix": "Serve the site exclusively over HTTPS and redirect HTTP to HTTPS.",
            }
        )

    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "vibecodesecurity-passive-check/1.4",
            "Origin": "https://evil.example.invalid",
        },
    )
    ctx = ssl.create_default_context()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310
            status = resp.status
            headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as err:
        status = err.code
        headers = {k.lower(): v for k, v in err.headers.items()}
        set_cookies = err.headers.get_all("Set-Cookie") or []
    except (urllib.error.URLError, ssl.SSLError, OSError) as err:
        return {"url": url, "error": str(err)}

    # 1. Missing security headers
    for hdr, sev, title in REQUIRED_HEADERS:
        if hdr == "strict-transport-security" and parsed.scheme != "https":
            continue
        if hdr not in headers:
            findings.append(
                {
                    "rule_id": f"WEB-MISSING-HEADER-{hdr.upper()}",
                    "severity": sev,
                    "title": title,
                    "fix": f"Configure the `{hdr}` response header at your web server, CDN, or framework middleware.",
                }
            )

    # 2. Frame-ancestors / X-Frame-Options clickjacking check
    csp_val = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp_val:
        findings.append(
            {
                "rule_id": "WEB-MISSING-CLICKJACKING-PROTECTION",
                "severity": "MEDIUM",
                "title": "Missing X-Frame-Options or CSP frame-ancestors header",
                "fix": "Set `frame-ancestors 'none'` (or `'self'`) in CSP or `X-Frame-Options: DENY`.",
            }
        )

    # 3. CORS reflection check
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "https://evil.example.invalid":
        findings.append(
            {
                "rule_id": "WEB-CORS-REFLECTED-ORIGIN",
                "severity": "CRITICAL" if acac == "true" else "HIGH",
                "title": "CORS reflects arbitrary Origin header",
                "fix": "Validate Origin against an explicit allowlist instead of echoing the request Origin.",
            }
        )
    elif acao == "*" and acac == "true":
        findings.append(
            {
                "rule_id": "WEB-CORS-WILDCARD-CREDENTIALS",
                "severity": "HIGH",
                "title": "CORS combines wildcard origin with Access-Control-Allow-Credentials: true",
                "fix": "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
            }
        )

    # 4. Cookie flags
    for cookie in set_cookies:
        cname = cookie.split("=", 1)[0].strip()
        clow = cookie.lower()
        if "httponly" not in clow:
            findings.append(
                {
                    "rule_id": "INSECURE-COOKIE",
                    "severity": "MEDIUM",
                    "title": f"Cookie '{cname}' missing HttpOnly attribute",
                    "fix": "Set HttpOnly on session and authentication cookies.",
                }
            )
        if parsed.scheme == "https" and "secure" not in clow:
            findings.append(
                {
                    "rule_id": "WEB-COOKIE-MISSING-SECURE",
                    "severity": "MEDIUM",
                    "title": f"Cookie '{cname}' missing Secure attribute on HTTPS site",
                    "fix": "Set Secure on all cookies served over HTTPS.",
                }
            )
        if "samesite" not in clow:
            findings.append(
                {
                    "rule_id": "WEB-COOKIE-MISSING-SAMESITE",
                    "severity": "LOW",
                    "title": f"Cookie '{cname}' missing SameSite attribute",
                    "fix": "Set SameSite=Lax (or Strict) to mitigate CSRF attacks.",
                }
            )

    return {
        "url": url,
        "status": status,
        "findings": findings,
        "verdict": (
            "FAIL"
            if any(f["severity"] == "CRITICAL" for f in findings)
            else "WARN"
            if any(f["severity"] == "HIGH" for f in findings)
            else "PASS"
        ),
    }


def format_url_check(report: dict[str, Any], fmt: str = "md") -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if "error" in report:
        return f"ERROR checking {report.get('url')}: {report['error']}\n"
    lines = [
        f"# Passive Web Check: {report['url']}",
        f"- Status: `{report['status']}` | Verdict: **{report['verdict']}** | Findings: `{len(report['findings'])}`",
        "",
    ]
    for f in report["findings"]:
        lines.append(f"- **[{f['severity']}] `{f['rule_id']}`** — {f['title']} (Fix: {f['fix']})")
    if not report["findings"]:
        lines.append("All checked HTTP security headers, cookie flags, and CORS policies look good.")
    return "\n".join(lines) + "\n"
