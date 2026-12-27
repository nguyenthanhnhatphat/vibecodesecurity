# Rule Catalog & Coverage

`vibecodesecurity` covers classic OWASP vulnerabilities, modern API/SaaS flaws, AI/MCP risks, mobile app hardening, IaC/CI misconfigurations, and source-code malware.

## 1. Secrets, Injection & Classic OWASP
- **Secrets & Config:** `HARDCODED-SECRET` (automatically redacted in reports), `AUTH-SESSION-LIFECYCLE`, `TLS-VERIFICATION-DISABLED`, `INSECURE-COOKIE`, `EXPRESS-MISSING-HELMET-OR-CORS`, `SENSITIVE-DATA-IN-LOGS`.
- **Injection & Execution:** `SQL-INJECTION` (taint-aware + Python AST), `NOSQL-INJECTION`, `SSTI`, `LDAP-INJECTION`, `XPATH-INJECTION`, `CRLF-INJECTION`, `LFI-RFI`, `ZIP-SLIP`, `REDOS`, `COMMAND-INJECTION`, `XSS`, `INSECURE-DESERIALIZATION` (`pickle`, `yaml.load`, `unserialize`, `Marshal.load`, `ObjectInputStream`, `eval`), `SSRF`, `PATH-TRAVERSAL`, `XXE`, `PROTOTYPE-POLLUTION`, `UNRESTRICTED-FILE-UPLOAD`, `OPEN-REDIRECT`.
- **Auth & Crypto:** `BROKEN-ACCESS-CONTROL`, `AUTHZ-PATH-PARITY`, `JWT-NONE-ALGORITHM`, `TIMING-ATTACK`, `CLICKJACKING`, `CSRF`, `MASS-ASSIGNMENT`, `WEAK-PASSWORD-HASHING`, `WEAK-CRYPTO`, `WEAK-RANDOMNESS`.

## 2. Route × Middleware AuthZ Matrix (9 Frameworks)
Automatically detects unguarded mutating routes and secondary bypass paths (`bulk`, `restore`, `clone`, `copy`, `export`, `import`, `refresh`, `approve`) in:
- **Laravel** (multi-line `->middleware()` + controller/service auth tracing)
- **Next.js** (App Router API routes + `'use server'` Server Actions)
- **Vue / Nuxt** (`server/api/**/*.post|put|patch|delete.*`)
- **Express / Fastify**
- **FastAPI / Flask**
- **Django / DRF** (`@api_view`)
- **Spring Boot** (`@PostMapping`, `@PutMapping`, `@PatchMapping`, `@DeleteMapping`)
- **Ruby on Rails** (`create`, `update`, `destroy`)
- **Go** (`Gin`, `Echo`, `Fiber`, `Chi`)

## 3. Server Verification, API Top 10 & Frontend UX
- **Server / API:** `SERVER-CLIENT-TRUSTED-PRICE`, `SERVER-RACE-CONDITION-BALANCE`, `SERVER-WEBHOOK-NO-SIGNATURE`, `SERVER-MISSING-RATE-LIMIT`, `SERVER-GRAPHQL-INTROSPECTION`, `SERVER-BIND-ALL-INTERFACES`, `API-SPEC-HTTP-SERVER`, `API-SPEC-NO-SECURITY`, `API-UNBOUNDED-QUERY`, `API-OUTBOUND-NO-TIMEOUT`.
- **Frontend & Deploy Config:** `FRONTEND-SECRET-ENV-PREFIX`, `FRONTEND-TOKEN-IN-LOCALSTORAGE`, `FRONTEND-INLINE-HTML-UNSANITIZED` (recognizes custom `clean*`/`sanitize*`/`escape*`/`purify*` helpers and `.vibecodesecurity.json` `sanitizers`), `FRONTEND-POSTMESSAGE-NO-ORIGIN`, `FRONTEND-INSECURE-WEBSOCKET`, `FRONTEND-MIXED-CONTENT`, `FRONTEND-REVERSE-TABNABBING`, `FRONTEND-MISSING-CSP-HEADER`, `WEB-COOKIE-INSECURE-FLAG`, `WEB-DIR-LISTING-ENABLED`, `WEB-SERVER-TOKENS-EXPOSED`.

## 4. Mobile APK / IPA & Reverse-Engineering Hardening
Supports direct scanning of compiled `.apk` (binary **AXML** decoder) and `.ipa` (binary **`bplist00`** decoder) plus mobile source (Android XML, Gradle, iOS plist, Flutter/Dart, React Native):
- `MOBILE-DEBUGGABLE`, `MOBILE-TEST-ONLY`, `MOBILE-CLEARTEXT-TRAFFIC`, `MOBILE-ALLOW-BACKUP`, `MOBILE-EXPORTED-COMPONENT`, `MOBILE-NETWORK-USER-CA` (ignores `<debug-overrides>`)
- `MOBILE-IOS-ATS-DISABLED`, `MOBILE-IOS-FILE-SHARING`
- `MOBILE-TLS-PINNING-BYPASS`, `MOBILE-OBFUSCATION-DISABLED`, `MOBILE-CLIENT-BYPASS-FLAG`, `MOBILE-INSECURE-STORAGE`, `MOBILE-WEBVIEW-RISK`, `MOBILE-WEBVIEW-DEBUGGING`
- `MOBILE-SENSITIVE-FILE-BUNDLED`, `MOBILE-ANDROID-STRINGS-SECRET`, `MOBILE-SOURCE-MAP-EXPOSED`, `MOBILE-UNOBFUSCATED-BUNDLE`, `MOBILE-EMBEDDED-DATABASE`, `MOBILE-NATIVE-DEBUG-SYMBOLS`, `MOBILE-SENSITIVE-ASSET-EXPOSED`, `MOBILE-UNSIGNED-APK`, `MOBILE-MISSING-SSL-PINNING`, `MOBILE-MISSING-INTEGRITY-CHECK`

## 5. Malware, Backdoors & Supply-Chain Protection
Designed to inspect shared/downloaded repos (e.g. YouTube/Telegram/third-party templates) before running them:
- `MALWARE-WEBSHELL-BACKDOOR`, `MALWARE-PHP-PREG-EVAL`, `MALWARE-OBFUSCATED-PAYLOAD`, `MALWARE-REVERSE-SHELL`
- `MALWARE-STEALER-TARGET` (Chrome, Brave, Discord `leveldb`, MetaMask, Telegram `tdata`, Exodus, `wallet.dat`)
- `MALWARE-STEALER-EXFIL` (sensitive reads correlated with Discord/Telegram/pastebin exfil URLs)
- `MALWARE-CRYPTO-CLIPPER`, `MALWARE-SUPPLY-CHAIN-HOOK` (`package.json` lifecycle scripts, `setup.py` `cmdclass`), `MALWARE-VSCODE-AUTORUN` (`.vscode/tasks.json` `folderOpen`)

## 6. IaC, CI/CD, AI/MCP & Code Quality
- **IaC / CI:** `IAC-DOCKER-ROOT-USER`, `IAC-DOCKER-LATEST-TAG`, `IAC-DOCKER-CURL-PIPE-SH`, `IAC-DOCKER-PRIVILEGED`, `IAC-EXPOSED-DB-PORT`, `CI-GHA-PR-TARGET`, `CI-GHA-SCRIPT-INJECTION`.
- **AI / LLM / MCP:** `LLM-PROMPT-INJECTION`, `EXCESSIVE-AGENCY` (including `trust_remote_code`, `allow_dangerous_deserialization`, `dangerouslySkipPermissions`).
- **Multi-Tenant:** `TENANT-ISOLATION` (excludes non-DB facades like `Cache::get`; downgrades system `Console/Commands` sweeps to `INFO`).
- **Quality:** `BUG-EMPTY-CATCH`, `BUG-BARE-EXCEPT`, `BUG-DEBUG-ARTIFACT`, `BUG-LOCALHOST-HARDCODED`, `CODE-TODO-MARKER`.
