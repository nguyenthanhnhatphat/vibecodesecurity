<h1 align="center">vibecodesecurity — Hybrid Security Scanner for AI-Written Code</h1>

<p align="center">
  Fast deterministic static pre-scanner (0 tokens, zero dependencies) + token-efficient AI deep audit skill for SaaS, OMS, and AI/MCP apps.<br>
  Free · Open source · MIT License · GitHub Code Scanning (SARIF v2.1.0)
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/version-v1.4.0-2ea44f" alt="Version 1.4.0">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776ab" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-zero-2ea44f" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/SARIF-v2.1.0-orange" alt="SARIF v2.1.0">
  <img src="https://img.shields.io/badge/Claude%20Code-%E2%9C%93-d97757" alt="Claude Code">
  <img src="https://img.shields.io/badge/OpenAI%20Codex-%E2%9C%93-black" alt="OpenAI Codex">
  <img src="https://img.shields.io/badge/Google%20Antigravity-%E2%9C%93-4285f4" alt="Google Antigravity">
</p>

<p align="center">
  <b><a href="#quick-start">Install</a></b> ·
  <b><a href="#examples-what-vibecodesecurity-catches">Examples</a></b> ·
  <b><a href="#benchmark-results">Benchmark</a></b> ·
  <b><a href="#rule-catalog">Rules</a></b> ·
  <b><a href="#github-actions-sarif--ci">CI / SARIF</a></b> ·
  <b><a href="README.vi.md">🇻🇳 Tiếng Việt</a></b>
</p>

<p align="center">
  <img src="docs/images/sample-report.svg" alt="vibecodesecurity v1.4 sample report preview" width="840"><br>
  <sub>Preview of a deterministic scan report combining classic OWASP checks, multi-tenant isolation, route auth parity, server/frontend hardening, mobile APK/IPA checks, and AI/MCP safety.</sub>
</p>

---

## One-Prompt AI Audit (Just Paste the Repo URL)

You don't need to install anything first — just tell **Claude Code, Codex, Antigravity, or Cursor**:

> *"Use https://github.com/nguyenthanhnhatphat/vibecodesecurity to scan this repo for security vulnerabilities and report findings with fixes."*

Any AI agent automatically reads [`AGENTS.md`](AGENTS.md), runs the fast local Python pre-scanner (zero dependencies, 0 extra tokens), loads only the matching rule packs, and verifies the results.

---

## What `vibecodesecurity` does

- **Runs in ~2 seconds with 0 LLM tokens:** a zero-dependency Python 3.10+ pre-scanner maps your repository before any AI reads a single line of code.
- **Builds a Route × Middleware × Auth Gate Matrix automatically:** supports **Laravel**, **Next.js (App Router + Server Actions)**, **Vue / Nuxt**, **Express / Fastify**, **FastAPI / Flask**, **Django / DRF**, **Spring Boot**, **Ruby on Rails**, and **Go (Gin / Echo / Fiber / Chi)** — highlighting mutation routes and secondary bypass paths (`bulk`, `restore`, `clone`, `copy`, `export`, `import`, `refresh`, `approve`) missing auth gates.
- **Deep APK/IPA & Mobile Hardening (Zero Dependencies):** decodes **binary `AndroidManifest.xml` (AXML)** and **binary Apple `Info.plist` (`bplist00`)** directly with Python stdlib — catches `debuggable`, `usesCleartextTraffic`, user CA trust, `strings.xml` secrets, exposed source maps/unencrypted DBs, disabled R8/ProGuard, TLS pinning bypasses, client bypass flags, debug symbols, and missing SSL pinning / integrity checks.
- **Server-Side Verification & Frontend UX Hardening:** catches client-trusted prices/roles, race conditions on balance/stock updates without transactions/locks, unsigned webhooks, missing auth rate limiting, `localStorage` tokens, `NEXT_PUBLIC_`/`VITE_` secret leaks, unsanitized HTML sinks, mixed content, and reverse tabnabbing.
- **Catches the most expensive SaaS & AI/MCP bugs:** multi-tenant leaks (`withoutGlobalScope()`, `withoutScopedBindings()`, unscoped jobs/exports/reports), **OWASP Top 10 for LLM (2025)** checklist, indirect prompt injection, excessive agency, `confirmed: true` self-confirm flags, and `trust_remote_code`.
- **Private & Community Rules:** keep proprietary team rules secret in `.vibecodesecurity/private-rules.json` (`--private-rules`), or contribute reusable JSON rules in `rules/community/`.
- **Optional Multi-Engine Orchestration & Ecosystem:** runs local SCA (`composer audit`, `npm audit`, `pip-audit`, `govulncheck`), optional `--with-semgrep` / `--with-trivy`, **MCP stdio server** (`vibecodesecurity mcp`), **VS Code extension starter** (`ide/vscode/`), **local HTML dashboard** (`vibecodesecurity report --serve`), and interactive setup (`vibecodesecurity init`).
- **Built for real CI/CD:** outputs **Markdown (`vi`/`en`)**, **JSON**, **SARIF v2.1.0** (plugs straight into **GitHub Security → Code scanning**), and **compact** (1-line/finding), supports **content-based fingerprint baselines** with `--baseline-expire-days`, **`.vibecodesecurity.json`** project config, **`--staged` / `--diff` / `--range`**, **pre-commit hooks**, and inline suppressions (`// vibecodesecurity-ignore`).
- **Python AST & IaC scanning:** zero-dependency stdlib AST checks for multi-line Python sinks, plus **Dockerfile**, **docker-compose**, and **GitHub Actions** workflow checks.
- **Next.js Server Actions & multi-line Laravel routes:** flags `'use server'` actions missing auth checks and handles multi-line chained `->middleware()` routes accurately.
- **Auto-drafts project context:** generates `.vibecodesecurity/context.draft.md` automatically from your detected stack, roles, and ungated routes.
- **100% local:** never uploads your source code to any external server.

---

## Why Hybrid (Static + AI) instead of prompt-only?

| Feature | Prompt-only scanners | `vibecodesecurity v1.4` |
|---|---|---|
| Speed on ~1,000-file repo | Slow shell greps (can hang on `build/`/`storage/`) | **~2.2 seconds** Python stdlib walker |
| Non-git / unborn HEAD repos | Often crashes on `git rev-parse HEAD` | Handled cleanly (`no-git` / `unborn`) |
| LLM context / token cost | Dumps huge rule sets upfront before scanning | Pre-scans locally & loads **only matching rule packs** |
| Route × AuthZ Matrix | Manual LLM guessing | **Auto-built** (9 frameworks: Laravel, Next.js, Nuxt, Express, FastAPI, Django, Spring, Rails, Go) |
| Compiled APK / IPA scanning | Needs jadx/MobSF/apktool | **Native binary AXML + `bplist00` decoder** (0 deps) |
| Server/Frontend & IaC/CI checks | Prompt rules only | **Static detectors + Python AST + Dockerfile/Compose/GHA** |
| AI/MCP & OWASP LLM Top 10 | Partial prompt notes | **Static detector + OWASP LLM 2025 checklist** |
| Multi-tenant job/export checks | Prompt rules only | **Static detector + AI checklist** |
| Dependency audit & Orchestration | Manual / separate step | Auto `composer`/`npm`/`pip-audit`/`govulncheck` + optional `--with-semgrep` / `--with-trivy` |
| CI/CD & IDE Integration | Markdown only | **SARIF v2.1.0**, **HTML**, **JSON**, **compact**, **MCP server**, **VS Code**, **Docker**, **GitHub Action** |
| Accepted debt & private rules | Re-flags old findings every run | **Content-hashed Baseline** (`--baseline-expire-days`) + **`.vibecodesecurity/private-rules.json`** |

---

## Architecture

```text
Your Repository
  │
  ▼
[Layer 1] Fast Deterministic Pre-Scanner (Python stdlib, ~2s, 0 LLM tokens)
  ├── Safe file walker (skips vendor/node_modules/storage/build/*.map; unborn-HEAD safe; file cache)
  ├── Taint-aware sink scanner + Python AST (Secrets redacted, SQLi, CmdI, XSS, SSRF, JWT, Crypto, Ruby/Java)
  ├── Route × Middleware Matrix (Laravel · Next.js · Nuxt · Express · FastAPI/Flask · Django · Spring · Rails · Go)
  ├── Server/Frontend, IaC/CI (Dockerfile · Compose · GHA), AI/MCP & Multi-Tenant detectors
  ├── Binary APK/IPA scanner (AXML + bplist00 + anti-crack / anti-bypass / asset protection)
  ├── Local SCA + optional orchestrator (Semgrep · Trivy) + private/community JSON rules
  └── Content-hashed Baseline (--baseline-expire-days), .vibecodesecurity.json & inline ignores
  │
  ▼
[Layer 2] Token-Efficient AI Deep Audit (Claude Code / Antigravity / Codex / MCP Server)
  └── Reads AGENTS.md + prescan.json and loads ONLY matching rule packs:
        • rules/saas-authz.md                (multi-tenant & cross-path authz parity)
        • rules/oms-fintech.md               (race conditions, overselling, refunds, COD reconciliation)
        • rules/ai-mcp.md                    (OWASP Top 10 for LLM 2025 & MCP tool safety)
        • rules/mobile-hardening.md          (APK/IPA anti-crack, anti-bypass, RE tool threat model)
        • rules/server-frontend-hardening.md (zero-trust server verification & safe frontend UX)
  │
  ▼
[Layer 3] Outputs: Markdown (vi/en) · HTML · JSON · SARIF v2.1.0 · Compact · Local Dashboard · VS Code
```

---

## Examples: What `vibecodesecurity` catches

### 1. AI / MCP Self-Confirmation (`EXCESSIVE-AGENCY`)
```typescript
// VULNERABLE: LLM can set confirmed=true itself after prompt injection
server.tool('approve_payout', { amount: z.number(), confirmed: z.boolean() }, async (args) => {
  if (args.confirmed) await transferMoney(args.amount);
});
```
**Fix:** remove `confirmed` from the LLM tool schema and require **out-of-band human confirmation** enforced outside the model.

### 2. Indirect Prompt Injection (`LLM-PROMPT-INJECTION`)
```typescript
// VULNERABLE: untrusted note/comment concatenated into system instructions
const messages = [{ role: 'system', content: `Review expense note: ${userNote}` }];
```
**Fix:** keep `system` instructions static, place untrusted data inside a delimited user message, and explicitly treat it as read-only data.

### 3. Multi-Tenant Leak (`TENANT-ISOLATION`)
```php
// VULNERABLE: disables global scope without re-scoping to the active tenant
$invoices = Invoice::withoutGlobalScope('tenant')->get();
```
**Fix:** remove `withoutGlobalScope()`, or explicitly scope every query (including background jobs, cron commands, and Excel exports) by `workspace_id` / `tenant_id`.

### 4. Next.js & Laravel Missing Auth Gate (`BROKEN-ACCESS-CONTROL` / `AUTHZ-PATH-PARITY`)
```typescript
// VULNERABLE: mutation route with no auth() / session check
export async function POST(req: Request) {
  const body = await req.json();
  return Response.json(await db.orders.create({ data: body }));
}
```
**Fix:** verify caller session and resource/tenant ownership at the top of the handler (or via route middleware like `right:` / `can:` in Laravel).

### 5. Taint-Aware SQL Injection (`SQL-INJECTION`)
```php
// HIGH: untrusted L1 request input interpolated directly into raw SQL
DB::raw("SELECT * FROM users WHERE name = '{$request->input('q')}'");

// INFO (not HIGH): internal constant/expression interpolated
DB::raw("sum({$internal})");
```

---

## Benchmark Results

Self-contained multi-language benchmark (`python3 scripts/benchmark.py`) covering **PHP/Laravel, TypeScript/Next.js/Express, Python/FastAPI, Go, AI/MCP, and multi-tenant isolation**, including safe decoys to measure false positives:

| Metric | Result |
|---|---|
| **Recall (True Positives)** | **35 / 35 (100.0%)** |
| **False Positive Rate (Safe Decoys)** | **0 / 9 (0.0%)** |
| **Unit & Integration Tests** | **21 / 21 passed** |
| **Self-scan (dogfood `vibecodesecurity`)** | **`PASS` · 0 findings** |
| **Real SaaS scan (~995 files, 308 routes, Laravel + React)** | **`PASS` · 0 CRITICAL / 0 HIGH · 2.28s** |

Run the benchmark yourself:

```bash
python3 scripts/benchmark.py
python3 -m unittest discover -s tests -v
```

---

## Quick Start

Requires **Python 3.10+** — zero third-party Python packages needed.

```bash
git clone https://github.com/nguyenthanhnhatphat/vibecodesecurity.git
cd vibecodesecurity

# Scan a repository (web, API, backend, Flutter, React Native, Android, iOS)
vibecodesecurity scan /path/to/your-repo

# Scan compiled mobile packages directly (no external tools required!)
vibecodesecurity scan app-release.apk
vibecodesecurity scan MyApp.ipa

# Install as a global CLI command (optional)
pip install -e .
vibecodesecurity scan .
```

### Common Commands

```bash
# Fast pre-commit & PR diff modes
vibecodesecurity scan . --staged
vibecodesecurity scan . --diff
vibecodesecurity scan . --range main..HEAD

# Output formats
vibecodesecurity scan . --format md --lang en --out report.md
vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json
vibecodesecurity scan . --format sarif --out results.sarif
vibecodesecurity scan . --format html --lang en --out report.html
vibecodesecurity scan . --format compact

# Interactive project setup (.vibecodesecurity.json + optional baseline & skill)
vibecodesecurity init .

# Baseline (CI fails only on NEW vulnerabilities)
vibecodesecurity scan . --save-baseline .vibecodesecurity/baseline.json --baseline-expire-days 90 --fail-on none
vibecodesecurity scan . --baseline .vibecodesecurity/baseline.json --fail-on high

# Optional Semgrep / Trivy orchestration
vibecodesecurity scan . --with-semgrep --with-trivy

# Local HTML dashboard (bound to 127.0.0.1), passive URL check, safe autofix & MCP server
vibecodesecurity report . --serve --port 8765
vibecodesecurity check-url https://example.com
vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch   # dry-run preview (pass --apply to write)
vibecodesecurity mcp

# One-command AI skill installer
vibecodesecurity install-skill --tool all   # claude | antigravity | codex | all
```

### Cross-Platform Distribution

- **Docker (no Python needed):**
  ```bash
  docker run --rm -v "$PWD:/workspace" ghcr.io/nguyenthanhnhatphat/vibecodesecurity scan . --format html --out report.html
  ```
- **GitHub Action (official `action.yml`):**
  ```yaml
  - uses: nguyenthanhnhatphat/vibecodesecurity@v1
    with:
      format: sarif
      out: vibecodesecurity-results.sarif
      fail-on: high
  ```
- **Homebrew / Scoop / Chocolatey manifests:** ready in [`packaging/homebrew/`](packaging/homebrew/vibecodesecurity.rb), [`packaging/scoop/`](packaging/scoop/vibecodesecurity.json), and [`packaging/chocolatey/`](packaging/chocolatey/vibecodesecurity.nuspec).

### Inline Suppressions

Suppress a verified false positive on the same line or the line right above:

```php
$output = shell_exec($safeConstantCmd); // vibecodesecurity-ignore
```

---

## GitHub Actions (SARIF) & Pre-commit

### GitHub Code Scanning
Copy [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml) into your repository to upload SARIF findings directly to **Security → Code scanning**:

```yaml
- name: Run vibecodesecurity (SARIF)
  run: |
    python3 -m pip install --no-cache-dir git+https://github.com/nguyenthanhnhatphat/vibecodesecurity.git
    vibecodesecurity scan . --format sarif --out vibecodesecurity-results.sarif --fail-on none
```

### Pre-commit Hook
Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/nguyenthanhnhatphat/vibecodesecurity
    rev: main
    hooks:
      - id: vibecodesecurity-staged
```

---

## Rule Catalog

| Category | Rule IDs | Languages / Frameworks |
|---|---|---|
| Secrets & Config | `HARDCODED-SECRET` · `AUTH-SESSION-LIFECYCLE` · `TLS-VERIFICATION-DISABLED` · `EXPRESS-MISSING-HELMET-OR-CORS` · `INSECURE-COOKIE` · `SENSITIVE-DATA-IN-LOGS` | All |
| Injection & Deserialization | `SQL-INJECTION` (taint-aware + Python AST) · `NOSQL-INJECTION` · `SSTI` · `LDAP-INJECTION` · `XPATH-INJECTION` · `CRLF-INJECTION` · `LFI-RFI` · `ZIP-SLIP` · `REDOS` · `COMMAND-INJECTION` · `XSS` · `INSECURE-DESERIALIZATION` (`pickle`, `yaml.load`, `unserialize`, `Marshal.load`, `ObjectInputStream`, `eval`) · `SSRF` · `PATH-TRAVERSAL` · `XXE` · `PROTOTYPE-POLLUTION` · `UNRESTRICTED-FILE-UPLOAD` · `OPEN-REDIRECT` | PHP, JS/TS, Python, Go, Ruby, Java |
| Auth & Crypto | `BROKEN-ACCESS-CONTROL` · `AUTHZ-PATH-PARITY` · `JWT-NONE-ALGORITHM` · `TIMING-ATTACK` · `CLICKJACKING` · `CSRF` · `MASS-ASSIGNMENT` · `WEAK-PASSWORD-HASHING` · `WEAK-CRYPTO` · `WEAK-RANDOMNESS` | Laravel, Next.js, Nuxt, Express, FastAPI/Flask, Django, Spring, Rails, Go |
| IaC & CI/CD | `IAC-DOCKER-ROOT-USER` · `IAC-DOCKER-LATEST-TAG` · `IAC-DOCKER-CURL-PIPE-SH` · `IAC-DOCKER-PRIVILEGED` · `IAC-EXPOSED-DB-PORT` · `CI-GHA-PR-TARGET` · `CI-GHA-SCRIPT-INJECTION` | Dockerfile, docker-compose, GitHub Actions |
| Multi-Tenant SaaS | `TENANT-ISOLATION` (`withoutGlobalScope`, unscoped jobs/exports/reports, `withoutScopedBindings`) | PHP/Laravel, JS/TS, Python, Go |
| AI / LLM / MCP | `LLM-PROMPT-INJECTION` · `EXCESSIVE-AGENCY` (MCP tool sprawl & LLM self-confirm flags) | JS/TS, Python, Go, PHP |
| Dependencies (SCA) | `VULNERABLE-DEPENDENCY` (`composer audit`, `npm audit`, `pip-audit`, `govulncheck`) | PHP, Node, Python, Go |
| Code Quality & Bugs | `BUG-EMPTY-CATCH` · `BUG-BARE-EXCEPT` · `BUG-DEBUG-ARTIFACT` · `BUG-LOCALHOST-HARDCODED` · `CODE-TODO-MARKER` | All |
| Server & Backend Verification | `SERVER-CLIENT-TRUSTED-PRICE` · `SERVER-RACE-CONDITION-BALANCE` · `SERVER-WEBHOOK-NO-SIGNATURE` · `SERVER-MISSING-RATE-LIMIT` · `SERVER-GRAPHQL-INTROSPECTION` · `SERVER-BIND-ALL-INTERFACES` · `API-SPEC-HTTP-SERVER` · `API-SPEC-NO-SECURITY` · `API-UNBOUNDED-QUERY` · `API-OUTBOUND-NO-TIMEOUT` | PHP/Laravel, JS/TS, Python, Go, OpenAPI/Swagger |
| Frontend Security & UX | `FRONTEND-SECRET-ENV-PREFIX` · `FRONTEND-TOKEN-IN-LOCALSTORAGE` · `FRONTEND-INLINE-HTML-UNSANITIZED` · `FRONTEND-POSTMESSAGE-NO-ORIGIN` · `FRONTEND-INSECURE-WEBSOCKET` · `FRONTEND-MIXED-CONTENT` · `FRONTEND-REVERSE-TABNABBING` · `FRONTEND-MISSING-CSP-HEADER` · `WEB-COOKIE-INSECURE-FLAG` · `WEB-DIR-LISTING-ENABLED` · `WEB-SERVER-TOKENS-EXPOSED` | React, Next.js, Vue, Angular, Svelte, HTML, Nginx, Vercel, Netlify, Apache |
| Malware & Supply-Chain | `MALWARE-WEBSHELL-BACKDOOR` · `MALWARE-OBFUSCATED-PAYLOAD` · `MALWARE-REVERSE-SHELL` · `MALWARE-STEALER-TARGET` · `MALWARE-STEALER-EXFIL` · `MALWARE-CRYPTO-CLIPPER` · `MALWARE-PHP-PREG-EVAL` · `MALWARE-SUPPLY-CHAIN-HOOK` · `MALWARE-VSCODE-AUTORUN` | PHP, JS/TS, Python, Shell, PS1, `package.json`, `setup.py`, `.vscode/tasks.json` |
| Mobile & APK/IPA | `MOBILE-DEBUGGABLE` · `MOBILE-TEST-ONLY` · `MOBILE-CLEARTEXT-TRAFFIC` · `MOBILE-ALLOW-BACKUP` · `MOBILE-EXPORTED-COMPONENT` · `MOBILE-IOS-ATS-DISABLED` · `MOBILE-IOS-FILE-SHARING` · `MOBILE-TLS-PINNING-BYPASS` · `MOBILE-NETWORK-USER-CA` · `MOBILE-OBFUSCATION-DISABLED` · `MOBILE-CLIENT-BYPASS-FLAG` · `MOBILE-INSECURE-STORAGE` · `MOBILE-WEBVIEW-RISK` · `MOBILE-WEBVIEW-DEBUGGING` · `MOBILE-SENSITIVE-FILE-BUNDLED` · `MOBILE-ANDROID-STRINGS-SECRET` · `MOBILE-SOURCE-MAP-EXPOSED` · `MOBILE-UNOBFUSCATED-BUNDLE` · `MOBILE-EMBEDDED-DATABASE` · `MOBILE-NATIVE-DEBUG-SYMBOLS` · `MOBILE-SENSITIVE-ASSET-EXPOSED` · `MOBILE-UNSIGNED-APK` · `MOBILE-MISSING-SSL-PINNING` · `MOBILE-MISSING-INTEGRITY-CHECK` | Android, iOS, Flutter, React Native, `.apk` (AXML), `.ipa` (bplist) |

Plus deep AI checklist rule packs in [`rules/`](rules/):
- [`rules/saas-authz.md`](rules/saas-authz.md)
- [`rules/oms-fintech.md`](rules/oms-fintech.md)
- [`rules/ai-mcp.md`](rules/ai-mcp.md)
- [`rules/mobile-hardening.md`](rules/mobile-hardening.md)
- [`rules/server-frontend-hardening.md`](rules/server-frontend-hardening.md)

---

## Limitations

`vibecodesecurity` is a fast first line of defense, not a guarantee of complete security:
- It does not replace a professional manual penetration test.
- Static heuristics can still miss complex multi-file logic bugs — always run the AI Deep Audit skill (`skills/vibecodesecurity/SKILL.md`) for critical releases.
- Remember to add `vibecodesecurity-reports/` to your repository's `.gitignore`.

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a vulnerability in `vibecodesecurity`, see [SECURITY.md](SECURITY.md).

## Acknowledgments & License

MIT License — Copyright (c) 2026 **Nguyễn Thanh Nhật Phát**.
Concept inspired by **Bùi Tấn Việt** (original creator of `vbsec`).
