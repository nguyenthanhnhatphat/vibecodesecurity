# AGENTS.md — Instructions for AI Agents (Claude Code, Codex, Antigravity, Cursor)

When a user gives you this repository URL (`https://github.com/nguyenthanhnhatphat/vibecodesecurity`) and asks you to scan their project, follow these exact steps:

## 1. Run the Fast Local Pre-Scanner (0 Tokens, ~1–2s)
Run from the user's target project directory (clone to a temp folder if not already installed):

```bash
git clone --depth 1 https://github.com/nguyenthanhnhatphat/vibecodesecurity.git /tmp/vibecodesecurity 2>/dev/null || true
python3 /tmp/vibecodesecurity/bin/vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json --fail-on none
```

For a compiled mobile package (`.apk` or `.ipa`), pass the file path directly instead of `.`.

## 2. Load Only Matching Deep-Audit Rule Packs
Read `vibecodesecurity-reports/prescan.json`, then load **only** the relevant checklists from `/tmp/vibecodesecurity/rules/`:
- `rules/saas-authz.md` — if `has_multi_tenant` is `true`
- `rules/oms-fintech.md` — if the repo handles orders, payments, balances, stock, or refunds
- `rules/ai-mcp.md` — if `has_ai_mcp` is `true`
- `rules/mobile-hardening.md` — if scanning `.apk`/`.ipa`, Android, iOS, Flutter, or React Native
- `rules/server-frontend-hardening.md` — for web apps, APIs, and SaaS backends

## 3. Verify & Report Concisely
- Verify each static finding using L1–L4 data-flow reasoning and dismiss proven false positives.
- Do **not** commit `vibecodesecurity-reports/` or expose raw secrets in the report.
- Output a concise report (severity, file:line, why it matters, exact fix) and offer to patch + add regression tests if the user wants fixes applied.

## 4. Safe Patch Proposals & Optimizations (Never Auto-Overwrite Risky Logic)
- For mechanical, zero-risk fixes (`yaml.load`, `SESSION_SECURE_COOKIE`, `httpOnly`, `autoindex`, `target="_blank"`, `debugger;`), run:
  ```bash
  python3 /tmp/vibecodesecurity/bin/vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch
  ```
  (This defaults to **dry-run** unified diff preview; only pass `--apply` after user approval.)
- For logic/security vulnerabilities (AuthZ, multi-tenant, race conditions, SQLi, SSRF, malware), propose a reviewable patch diff plus a regression test — never silently overwrite business logic without user confirmation.
