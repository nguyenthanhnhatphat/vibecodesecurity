# vibecodesecurity Wiki

Welcome to the official documentation for **`vibecodesecurity` v1.4.0** — a zero-dependency, hybrid security scanner combining a fast deterministic Python pre-scanner (0 LLM tokens) with a token-efficient AI deep audit workflow.

## Why Hybrid (Static + AI)?
- **Fast & Local:** Scans ~1,000 files in ~2 seconds using only Python 3.10+ stdlib. Your source code never leaves your machine.
- **Broad Coverage:** Web apps, APIs (9 frameworks + OpenAPI/Swagger), SaaS multi-tenant backends, compiled mobile packages (`.apk` / `.ipa` with binary AXML & `bplist00` decoding), AI/MCP apps (OWASP LLM Top 10 2025), IaC/CI configs, and malware/supply-chain detection.
- **Token-Efficient AI Audit:** Instead of dumping huge rule sets into an LLM prompt, Layer 1 builds a structured `prescan.json` and loads only the matching checklists from `rules/`.

## 3-Layer Architecture
1. **Layer 1 — Static Pre-Scanner:** Safe file traversal (with `file_cache`, unborn-HEAD handling, `bootstrap/ssr/` & build artifact skipping), taint-aware sink scanning, Python AST checks, Route × Middleware matrix, binary APK/IPA analysis, local SCA, and optional Semgrep/Trivy orchestration.
2. **Layer 2 — AI Deep Audit:** Guided by `AGENTS.md` and `skills/vibecodesecurity/SKILL.md` for L1–L4 cross-file data-flow verification.
3. **Layer 3 — Actionable Outputs:** Markdown (`vi`/`en`), self-contained HTML, JSON, SARIF v2.1.0, compact terminal output, local dashboard (`report --serve`), and dry-run safe autofix diffs (`fix`).

## Quick Navigation
- **[Getting Started](Getting-Started)** — Installation options (CLI, Docker, GitHub Action, Homebrew, Scoop, Chocolatey) and first scan.
- **[AI Agents & MCP Server](AI-Agents-and-MCP)** — One-prompt usage with Claude Code, Codex, Antigravity, Cursor, and stdio MCP integration.
- **[Rule Catalog & Coverage](Rule-Catalog)** — Complete overview of security rules across Web, API, Mobile, Malware, AI/MCP, and IaC.
- **[Private & Community Rules](Private-and-Community-Rules)** — Keeping proprietary rules secret while contributing reusable JSON rules.
- **[CI/CD, Baseline & Autofix](CI-CD-Baseline-and-Autofix)** — GitHub Code Scanning (SARIF), baselines with expiry, pre-commit hooks, `check-url`, and `fix`.

## Important Disclaimer
`vibecodesecurity` is a first line of defense, not a replacement for a professional manual penetration test. When inspecting untrusted repositories downloaded from the internet, always run with `--no-sca` **before** running `npm install` or opening the folder in an IDE.
