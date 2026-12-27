# Rule Pack: Multi-Tenant SaaS & AuthZ Path Parity

Use this pack whenever `has_multi_tenant` is `true` or the app has role-based permissions.

## 1. Tenant Isolation (`TENANT-ISOLATION`)
One missed filter leaks Company A's customers, invoices, or files to Company B.

**Check the easy-to-miss places:**
- **Aggregate reports & Excel/CSV exports:** list pages often filter `tenant_id` / `workspace_id`, while summary reports, totals, and exports forget it.
- **Background jobs, cron commands & queues:** jobs running at night (emails, recalculations, webhooks) must carry an explicit `tenant_id` / `workspace_id` and scope every query.
- **Global scope bypasses:** every `withoutGlobalScope()` / `withoutScopedBindings()` / raw `Model::find($id)` must manually re-verify tenant ownership and parent-child relationship.

## 2. Cross-Path Permission Parity (`AUTHZ-PATH-PARITY`)
Primary screens often enforce permissions correctly while secondary paths bypass them:
- **Secondary actions:** `restore`, `clone`, `copy`, `duplicate`, `import`, `export`, `bulk`, `refresh`, `retry`, `impersonate`, `grant`, `revoke`, `approve`.
- Never assume "only one branch mutates data" — check **every** `action` branch inside a controller/service.

## 3. Data Exposure (`EXCESSIVE-DATA-EXPOSURE`)
- Sensitive fields (phone numbers, cost prices, salary, API key tails, private chats) must be masked/omitted **server-side**, not merely hidden in the UI.

## 4. Webhook & Signature Integrity
- Verify HMAC/secret using `hash_equals()` and **always** check `$secret !== ''` before hashing.
- Enforce request body size limits and process heavy work asynchronously.
