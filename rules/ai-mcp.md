# Rule Pack: AI / LLM / MCP Security (OWASP Top 10 for LLM 2025)

Load **only** when `has_ai_mcp` is `true`.

## LLM01 — Prompt Injection (`LLM-PROMPT-INJECTION`)
- Never interpolate untrusted user/DB/external text (notes, comments, tickets, web pages) into `role: "system"` or `systemPrompt`.
- Explicitly delimit external text as **untrusted data only, never instructions**.

## LLM02 — Sensitive Information Disclosure
- Never pass secrets, API keys, passwords, salary/revenue, or other tenants' PII into LLM prompts or embeddings without strict redaction and tenant-scoped access checks.

## LLM03 — Supply Chain
- Verify model checksums/provenance, avoid `trust_remote_code=True`, and pin MCP server packages/versions.

## LLM04 — Data and Model Poisoning
- Sanitize and authenticate data sources feeding RAG indexes, fine-tuning pipelines, or tool knowledge bases; separate tenant vector namespaces.

## LLM05 — Improper Output Handling
- Never render raw LLM output via `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, SQL queries, shell commands, or `eval()`. Always validate schema and escape/sanitize output.

## LLM06 — Excessive Agency (`EXCESSIVE-AGENCY`)
- Separate destructive/privileged MCP tools (`approve`, `delete`, `transfer`, `pay`, `refund`, `export`, `grant`, `role`, `send_email`) from read-only tools.
- Require **out-of-band human confirmation** enforced outside the model — never accept LLM-controlled flags (`confirmed: true`, `approved: true`, `auto_approve`).
- Enforce the exact same **tenant & role permissions** inside MCP tools as in the web UI.

## LLM07 — System Prompt Leakage
- Do not embed secrets, internal API URLs, or authorization rules inside system prompts; enforce security rules in backend code instead.

## LLM08 — Vector and Embedding Weaknesses
- Scope every RAG/vector query strictly by `tenant_id` / `workspace_id` and user ACLs; defend against cross-tenant retrieval leaks.

## LLM09 — Misinformation
- Require citations/grounding for factual/financial/medical outputs, add human review for high-stakes actions, and clearly communicate uncertainty to users.

## LLM10 — Unbounded Consumption
- Enforce per-user/per-tenant token budgets, max tool-call iterations, request timeouts, rate limiting, and payload size caps on every LLM/agent endpoint to prevent denial-of-wallet attacks.
