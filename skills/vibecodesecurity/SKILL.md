---
name: vibecodesecurity
description: Hybrid security scanner for vibe-coded SaaS, OMS, and AI/MCP apps. Runs fast static pre-scan first (0 tokens) to build route matrix, sink pack, SCA summary, and auto-drafted context, then applies targeted L1-L4 AI deep audit.
---

# vibecodesecurity (Token-Efficient AI Security Audit)

## Workflow (Always Follow This Order)

1. **Run the deterministic pre-scanner first (1–3s, 0 tokens):**
   ```bash
   vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json --fail-on none
   ```
   This automatically produces:
   - `vibecodesecurity-reports/prescan.json` (stack, multi-tenant/AI flags, **Route × Middleware Matrix**, static sink hits, SCA results)
   - `.vibecodesecurity/context.draft.md` (auto-drafted security invariants — refine with user if needed)

2. **Load only the rule packs that apply:**
   - Always check `rules/saas-authz.md` if `has_multi_tenant` is `true`
   - Always check `rules/oms-fintech.md` if the repo has orders, payments, stock, debts, returns, or reconciliation
   - Load `rules/ai-mcp.md` **only** if `has_ai_mcp` is `true`
   - Load `rules/mobile-hardening.md` if scanning `.apk`/`.ipa` or if `frameworks`/languages include mobile (`dart`, `kotlin`, `swift`, Android/iOS/Flutter/React Native)
   - Always check `rules/server-frontend-hardening.md` for web/API apps to verify server-side enforcement and safe frontend UX

3. **Verify each pre-scan finding with L1–L4 data-flow reasoning:**
   - **L1 (Untrusted):** request body/query/headers, webhooks, uploaded files, external API responses
   - **L2 (Semi-trusted):** DB values originating from user input
   - **L3 (Trusted):** hardcoded constants, internal config
   - **L4 (System):** validated env vars, internal paths
   - Dismiss proven false positives (e.g. allowlisted `redirect()->away()` URLs, DOMParser-sanitized HTML, `hash_equals` guarded with `$secret !== ''`).

4. **Check cross-path AuthZ parity** on every route flagged in `routes_analyzed` where `is_mutation=true` and `has_right_gate=false` and `has_can_gate=false` (especially `bulk`, `refresh`, `export`, `import`, `clone`, `retry`, `webhook`, `job`).

5. **Propose safe patches & regression tests (dry-run first):**
   - For trivial mechanical fixes, preview a unified diff via `vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch` (do not pass `--apply` without user confirmation).
   - For CRITICAL/HIGH/MEDIUM logic fixes (AuthZ, tenant, money, SQLi, SSRF), output a reviewable diff and write a regression test (PHPUnit / Jest / Vitest / pytest) proving the exploit fails after patching.

6. **Deliver concise bilingual report** (Markdown `vi`/`en` + JSON + optional SARIF).
