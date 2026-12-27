# AI Agents & MCP Server

`vibecodesecurity` is designed to work smoothly with AI coding agents (**Claude Code, OpenAI Codex, Google Antigravity, Cursor**) while keeping token usage low.

## 1. One-Prompt Audit (No Prior Setup)
When an AI agent has terminal access, simply paste the repository URL:

> *"Use https://github.com/nguyenthanhnhatphat/vibecodesecurity to scan this repo for security vulnerabilities and propose fixes."*

The agent reads **`AGENTS.md`** automatically and follows a strict 4-step workflow:
1. Clones/runs `vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json --fail-on none`.
2. Loads **only** the matching checklists from `rules/` based on detected signals (`has_multi_tenant`, `has_ai_mcp`, mobile, web/API, OMS/FinTech).
3. Verifies each static finding with L1–L4 data-flow reasoning and dismisses false positives.
4. Previews safe mechanical fixes via `vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch` and proposes reviewable diffs + regression tests for logic/security fixes.

## 2. Installing the Skill Locally
```bash
vibecodesecurity install-skill --tool all   # claude | antigravity | codex | all
```

## 3. Using the Official MCP Server (`vibecodesecurity mcp`)
`vibecodesecurity` includes a zero-dependency **stdio JSON-RPC 2.0 MCP server** exposing:
- `scan_repo` — runs a static scan on a directory or `.apk`/`.ipa` and returns structured JSON findings.
- `get_routes` — returns the extracted Route × Middleware × Auth Gate matrix.

Example MCP client config:
```json
{
  "mcpServers": {
    "vibecodesecurity": {
      "command": "vibecodesecurity",
      "args": ["mcp"]
    }
  }
}
```

## 4. Deep-Audit Rule Packs
| Rule Pack | When Loaded |
|---|---|
| `rules/saas-authz.md` | Multi-tenant SaaS (`workspace_id`, `tenant_id`, etc.) |
| `rules/oms-fintech.md` | Orders, payments, balances, stock, refunds, COD |
| `rules/ai-mcp.md` | AI/LLM/MCP repos (OWASP Top 10 for LLM 2025) |
| `rules/mobile-hardening.md` | Android, iOS, Flutter, React Native, `.apk`, `.ipa` |
| `rules/server-frontend-hardening.md` | Web apps, APIs, and SaaS backends |
