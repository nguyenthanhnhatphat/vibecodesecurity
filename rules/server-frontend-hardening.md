# Server-Side Verification & Frontend Security (UX) Checklist

Load this rule pack for web apps, APIs, SaaS backends, and mobile app backends where client requests must NEVER be trusted directly.

## Part A — Server / Backend Verification (Zero-Trust Client)
- [ ] **Never trust client calculations:** recompute prices, discounts, taxes, totals, shipping fees, and entitlements strictly on the server from database records.
- [ ] **Verify authorization on every endpoint & branch:** authenticate the caller AND verify ownership/tenant/role on `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `bulk`, `export`, `restore`, and Server Actions.
- [ ] **Atomic money/stock transitions:** wrap balance, wallet, refund, coupon, and inventory updates inside a DB transaction with row-level locking (`lockForUpdate()` / `SELECT ... FOR UPDATE`) and an idempotency key.
- [ ] **Webhook authenticity & replay protection:** verify HMAC signatures with constant-time comparison (`hash_equals`, `crypto.timingSafeEqual`, `hmac.compare_digest`, `constructEvent`), reject stale timestamps, and store processed event IDs for idempotency.
- [ ] **Rate limiting & brute-force defense:** protect login, signup, OTP, password reset, and public APIs with both IP and account-level throttling + safe lockout UX.
- [ ] **Schema validation & allowlisting:** validate request payloads with strict schemas (Zod / Pydantic / FormRequest) and explicitly pick allowed fields — never spread `req.body` or `$request->all()` into DB writes.
- [ ] **App Attestation for mobile APIs:** require Play Integrity (Android) or App Attest/DeviceCheck (iOS) tokens on sensitive mobile endpoints (payments, licensing, referrals, account recovery).
- [ ] **Production API hygiene:** disable GraphQL introspection and debug stack traces in production; return safe, user-friendly error messages with a correlation ID.

## Part B — Frontend Security & Safe UX
- [ ] **Cookie-based sessions over Web Storage:** store session/refresh tokens in `HttpOnly; Secure; SameSite=Lax` cookies instead of `localStorage`/`sessionStorage`. Pair state-changing cookie routes with CSRF protection.
- [ ] **No backend secrets in public env vars:** never put secrets, private keys, or `service_role` keys inside `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, or `EXPO_PUBLIC_*`.
- [ ] **Safe HTML rendering:** avoid `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, and `bypassSecurityTrustHtml`; if rich HTML is required, sanitize strictly with `DOMPurify`.
- [ ] **Security headers:** serve `Content-Security-Policy` (CSP), `Strict-Transport-Security` (HSTS), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `frame-ancestors`.
- [ ] **Safe links & mixed content:** load all scripts/styles/iframes over HTTPS and add `rel="noopener noreferrer"` to external `target="_blank"` links.
- [ ] **Security-friendly UX:**
  - Use generic login/reset messages ("If the account exists, we sent a link") to prevent user enumeration.
  - Handle session expiry gracefully (redirect to login preserving the user's target route without losing drafts).
  - Show clear, actionable confirmation dialogs for destructive or high-value actions (transfers, deletes, permission changes).
  - Mask sensitive values (tokens, API keys, card numbers, phone/email) in the UI and provide explicit reveal/copy controls.
