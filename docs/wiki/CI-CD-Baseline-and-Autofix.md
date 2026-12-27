# CI/CD, Baseline & Autofix

## 1. GitHub Actions (SARIF Code Scanning)
Copy `.github/workflows/security-scan.yml` to run unit tests, benchmark, and upload SARIF v2.1.0 findings directly to **Security → Code scanning** — or use the official composite action:

```yaml
- uses: nguyenthanhnhatphat/vibecodesecurity@v1
  with:
    format: sarif
    out: vibecodesecurity-results.sarif
    fail-on: high
```

## 2. Pre-commit Hook
Add to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/nguyenthanhnhatphat/vibecodesecurity
    rev: v1.4.0
    hooks:
      - id: vibecodesecurity-staged
```

## 3. Baseline Management (Fail Only on New Findings)
Fingerprints are hashed by `rule_id|file|normalized_snippet`, so adding blank lines or imports above a finding does **not** break baseline suppression.

```bash
# Save existing accepted debt with a 90-day expiry
vibecodesecurity scan . --save-baseline .vibecodesecurity/baseline.json \
  --baseline-expire-days 90 --fail-on none

# In CI: fail only on NEW high/critical findings
vibecodesecurity scan . --baseline .vibecodesecurity/baseline.json --fail-on high
```

## 4. Inline Suppressions
Suppress a verified false positive on the same line or the line immediately above:
```php
$output = shell_exec($safeConstantCmd); // vibecodesecurity-ignore
```

## 5. Safe Deterministic Autofix (`vibecodesecurity fix`)
`fix` defaults to **dry-run** unified diff preview — it never overwrites business logic:

```bash
# Preview unified diff and save to patch file
vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch

# Apply only after reviewing the diff
vibecodesecurity fix . --apply
```

Currently supported zero-risk mechanical fixes:
- `yaml.load(` → `yaml.safe_load(`
- `SESSION_SECURE_COOKIE=false` → `true` (`.env.example` / `.sample` / `.template`)
- `httpOnly: false` → `httpOnly: true`
- Django `SESSION_COOKIE_SECURE` / `CSRF_COOKIE_SECURE = False` → `= True`
- Nginx `autoindex on` → `autoindex off`
- Apache `Options +Indexes` → `Options -Indexes`
- `<a target="_blank">` missing `rel=` → adds `rel="noopener noreferrer"`
- Leftover standalone `debugger;` statements

## 6. Passive Website Check (`check-url`)
Inspect a live website's HTTPS, security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` / `frame-ancestors`), CORS reflection, and `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`):

```bash
vibecodesecurity check-url https://example.com
vibecodesecurity check-url https://example.com --format json
```
