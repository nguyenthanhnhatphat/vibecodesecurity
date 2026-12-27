<h1 align="center">vibecodesecurity — Công cụ quét bảo mật lai cho code AI viết</h1>

<p align="center">
  Kết hợp engine quét tĩnh siêu nhanh (0 token, 0 thư viện ngoài) + skill AI Deep Audit tiết kiệm token cho app SaaS, OMS và AI/MCP.<br>
  Miễn phí · Mã nguồn mở · Giấy phép MIT · Xuất chuẩn SARIF v2.1.0 cho GitHub Security
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/phi%C3%AAn%20b%E1%BA%A3n-v1.4.0-2ea44f" alt="Version 1.4.0">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776ab" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/th%C6%B0%20vi%E1%BB%87n%20ngo%C3%A0i-0-2ea44f" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/SARIF-v2.1.0-orange" alt="SARIF v2.1.0">
  <img src="https://img.shields.io/badge/Claude%20Code-%E2%9C%93-d97757" alt="Claude Code">
  <img src="https://img.shields.io/badge/OpenAI%20Codex-%E2%9C%93-black" alt="OpenAI Codex">
  <img src="https://img.shields.io/badge/Google%20Antigravity-%E2%9C%93-4285f4" alt="Google Antigravity">
</p>

<p align="center">
  <b><a href="#cài-đặt--sử-dụng-nhanh">Cài đặt</a></b> ·
  <b><a href="#ví-dụ-những-lỗi-vibecodesecurity-bắt-được">Ví dụ thực tế</a></b> ·
  <b><a href="#kết-quả-benchmark">Benchmark</a></b> ·
  <b><a href="#danh-mục-rule">Danh mục Rule</a></b> ·
  <b><a href="#tích-hợp-github-actions-sarif--pre-commit">CI / SARIF</a></b> ·
  <b><a href="README.md">🇬🇧 English</a></b>
</p>

<p align="center">
  <img src="docs/images/sample-report.svg" alt="Ảnh xem trước báo cáo vibecodesecurity v1.4" width="840"><br>
  <sub>Báo cáo mẫu kết hợp lỗi OWASP kinh điển, cô lập dữ liệu đa công ty, phân quyền route, bảo mật server/frontend, APK/IPA và AI/MCP.</sub>
</p>

---

## Quét nhanh bằng 1 câu cho AI (chỉ cần dán link repo)

Bạn không cần cài đặt trước — chỉ cần nhắn **Claude Code, Codex, Antigravity hoặc Cursor**:

> *"Hãy dựa vào repo https://github.com/nguyenthanhnhatphat/vibecodesecurity để quét lỗ hổng bảo mật cho dự án này và đề xuất cách sửa."*

AI sẽ tự đọc [`AGENTS.md`](AGENTS.md), chạy engine quét tĩnh cục bộ (0 thư viện ngoài, 0 token thừa), chỉ nạp đúng rule pack liên quan rồi kiểm chứng kết quả.

---

## `vibecodesecurity` làm được gì?

- **Chạy ~2 giây, tốn 0 token:** engine Python 3.10+ (không cài thư viện ngoài) dựng sẵn bản đồ bảo mật của repo trước khi AI đọc code.
- **Tự dựng bảng Route × Middleware × Quyền:** hỗ trợ **Laravel**, **Next.js (App Router + Server Actions)**, **Vue / Nuxt**, **Express / Fastify**, **FastAPI / Flask**, **Django / DRF**, **Spring Boot**, **Ruby on Rails**, và **Go (Gin / Echo / Fiber / Chi)** — tự tô sáng route ghi/sửa/xóa và đường phụ (`bulk`, `restore`, `clone`, `copy`, `export`, `import`, `refresh`, `approve`) thiếu kiểm tra quyền.
- **Quét APK/IPA chuyên sâu (0 thư viện ngoài):** giải mã trực tiếp **binary `AndroidManifest.xml` (AXML)** và **binary Apple `Info.plist` (`bplist00`)** — bắt `debuggable`, `usesCleartextTraffic`, tin cậy user CA, secret trong `strings.xml`, lộ source map/DB không mã hóa, tắt R8/ProGuard, bypass SSL pinning, cờ bypass phía client, debug symbol, và thiếu SSL pinning / integrity check.
- **Xác thực Server & Bảo mật Frontend (UX):** bắt nhận giá/role thẳng từ client, race condition số dư/tồn kho thiếu transaction/lock, webhook thiếu chữ ký HMAC, thiếu rate limit đăng nhập/OTP, lưu token trong `localStorage`, lộ secret qua prefix `NEXT_PUBLIC_`/`VITE_`, HTML sink thiếu sanitizer, mixed content và reverse tabnabbing.
- **Bắt lỗi SaaS & AI/MCP:** lọt dữ liệu giữa các công ty (`withoutGlobalScope()`, `withoutScopedBindings()`, job/export/report quên lọc tenant), checklist **OWASP Top 10 for LLM (2025)**, prompt injection, excessive agency, cờ tự duyệt `confirmed: true`, và `trust_remote_code`.
- **Rule riêng tư & cộng đồng:** giữ luật nội bộ bí mật tại `.vibecodesecurity/private-rules.json` (`--private-rules`) không lộ trên repo công khai, và đóng góp rule JSON dùng chung tại `rules/community/`.
- **Điều phối đa engine & hệ sinh thái AI/IDE:** tự chạy SCA (`composer`, `npm`, `pip-audit`, `govulncheck`), tùy chọn `--with-semgrep` / `--with-trivy`, **MCP stdio server** (`vibecodesecurity mcp`), **VS Code extension starter** (`ide/vscode/`), **dashboard HTML cục bộ** (`vibecodesecurity report --serve`) và thiết lập tương tác (`vibecodesecurity init`).
- **Chuẩn CI/CD chuyên nghiệp:** xuất **Markdown (`vi`/`en`)**, **JSON**, **SARIF v2.1.0** (đẩy thẳng lên tab **GitHub Security → Code scanning**) và **compact** (1 dòng/lỗi), hỗ trợ **Baseline** theo nội dung ổn định kèm `--baseline-expire-days`, cấu hình dự án **`.vibecodesecurity.json`**, **`--staged` / `--diff` / `--range`**, **pre-commit hook**, và bỏ qua cục bộ (`// vibecodesecurity-ignore`).
- **Quét AST Python & IaC/CI:** kiểm tra đa dòng bằng Python `ast` (0 thư viện ngoài), cùng các rule cho **Dockerfile**, **docker-compose**, và **GitHub Actions**.
- **Next.js Server Actions & Laravel route đa dòng:** bắt `'use server'` thiếu kiểm tra quyền và xử lý chính xác route Laravel nối dòng `->middleware()`.
- **Tự nháp luật dự án:** sinh `.vibecodesecurity/context.draft.md` tự động từ stack, phân quyền và danh sách route nghi vấn.
- **Chạy hoàn toàn trên máy:** không gửi mã nguồn của bạn lên bất kỳ server ngoài nào.

---

## Vì sao chọn kiến trúc Hybrid (Static + AI)?

| Tiêu chí | Scanner thuần prompt | `vibecodesecurity v1.4` |
|---|---|---|
| Tốc độ trên repo ~1.000 file | Grep chậm, dễ treo ở `build/`/`storage/` | **~2.2 giây** (Python stdlib) |
| Repo mới / chưa có commit đầu (unborn HEAD) | Dễ lỗi `git rev-parse HEAD` | Xử lý gọn (`no-git` / `unborn`) |
| Chi phí token / context LLM | Nạp toàn bộ rule trước khi quét | Quét tĩnh trước, chỉ nạp **đúng rule pack cần thiết** |
| Bảng Route × Quyền | AI tự đoán thủ công | **Tự dựng** (9 framework: Laravel, Next.js, Nuxt, Express, FastAPI, Django, Spring, Rails, Go) |
| Quét gói APK / IPA đã đóng gói | Cần cài jadx/MobSF/apktool | **Tự giải mã binary AXML + `bplist00`** (0 deps) |
| Server/Frontend & IaC/CI | Chỉ có rule chữ | **Detector tĩnh + Python AST + Dockerfile/Compose/GHA** |
| AI/MCP & OWASP LLM Top 10 | Chỉ có ghi chú rời rạc | **Detector tĩnh + Checklist OWASP LLM 2025** |
| Job nền / Export quên lọc tenant | Chỉ có rule chữ | **Detector tĩnh + Checklist AI** |
| Audit thư viện & Điều phối | Phải chạy riêng | Tự gọi `composer`/`npm`/`pip-audit`/`govulncheck` + tùy chọn `--with-semgrep` / `--with-trivy` |
| Tích hợp CI/CD & IDE | Markdown đơn thuần | **SARIF v2.1.0**, **HTML**, **JSON**, **compact**, **MCP server**, **VS Code**, **Docker**, **GitHub Action** |
| Quản lý nợ kỹ thuật & rule riêng | Báo lại lỗi cũ mãi mãi | **Baseline theo nội dung** (`--baseline-expire-days`) + **`.vibecodesecurity/private-rules.json`** |

---

## Kiến trúc 3 tầng

```text
Mã nguồn (Repository)
  │
  ▼
[Tầng 1] Engine quét tĩnh (Python stdlib, ~2s, 0 token)
  ├── Duyệt file an toàn (bỏ vendor/node_modules/storage/build/*.map; không lỗi unborn HEAD; cache đọc file)
  ├── Quét sink nhận diện taint L1 + Python AST (che secret thật, SQLi, CmdI, XSS, SSRF, JWT, Crypto, Ruby/Java)
  ├── Bảng Route × Middleware (Laravel · Next.js · Nuxt · Express · FastAPI/Flask · Django · Spring · Rails · Go)
  ├── Detector Server/Frontend, IaC/CI (Dockerfile · Compose · GHA), AI/MCP & Multi-Tenant
  ├── Quét APK/IPA nhị phân (AXML + bplist00 + chống crack/bypass/đục asset)
  ├── SCA local + điều phối tùy chọn (Semgrep · Trivy) + rule riêng/cộng đồng
  └── Baseline ổn định (--baseline-expire-days), .vibecodesecurity.json & bỏ qua cục bộ
  │
  ▼
[Tầng 2] AI Deep Audit tiết kiệm token (Claude Code / Antigravity / Codex / MCP Server)
  └── Đọc AGENTS.md + prescan.json và CHỈ nạp đúng rule pack liên quan:
        • rules/saas-authz.md                (cô lập tenant & kiểm quyền lệch giữa các đường)
        • rules/oms-fintech.md               (race condition, bán vượt tồn, hoàn tiền, đối soát COD)
        • rules/ai-mcp.md                    (OWASP Top 10 for LLM 2025 & bảo mật MCP)
        • rules/mobile-hardening.md          (APK/IPA chống crack, chống bypass, threat model công cụ RE)
        • rules/server-frontend-hardening.md (xác thực server zero-trust & bảo mật frontend/UX)
  │
  ▼
[Tầng 3] Đầu ra: Markdown (vi/en) · HTML · JSON · SARIF v2.1.0 · Compact · Dashboard · VS Code
```

---

## Ví dụ những lỗi `vibecodesecurity` bắt được

### 1. AI tự duyệt hành động nguy hiểm (`EXCESSIVE-AGENCY`)
```typescript
// LỖI: LLM có thể tự truyền confirmed=true khi dính prompt injection
server.tool('approve_payout', { amount: z.number(), confirmed: z.boolean() }, async (args) => {
  if (args.confirmed) await transferMoney(args.amount);
});
```
**Cách sửa:** bỏ cờ `confirmed` khỏi schema tool của AI và bắt buộc xác nhận bởi **người thật ngoài luồng LLM**.

### 2. Prompt Injection gián tiếp (`LLM-PROMPT-INJECTION`)
```typescript
// LỖI: ghép thẳng ghi chú người dùng vào chỉ dẫn hệ thống
const messages = [{ role: 'system', content: `Review expense note: ${userNote}` }];
```
**Cách sửa:** giữ `system` cố định, tách dữ liệu không tin cậy vào `user` message có đánh dấu rõ "chỉ là dữ liệu để đọc, không phải lệnh".

### 3. Lọt dữ liệu giữa các công ty (`TENANT-ISOLATION`)
```php
// LỖI: tắt global scope mà không lọc lại theo tenant hiện tại
$invoices = Invoice::withoutGlobalScope('tenant')->get();
```
**Cách sửa:** bỏ `withoutGlobalScope()`, hoặc lọc tường minh `workspace_id` / `tenant_id` ở mọi truy vấn (kể cả job chạy đêm, lệnh cron và file xuất Excel).

### 4. API mutation thiếu kiểm tra đăng nhập / quyền (`BROKEN-ACCESS-CONTROL` / `AUTHZ-PATH-PARITY`)
```typescript
// LỖI: route POST không có auth() / session check
export async function POST(req: Request) {
  const body = await req.json();
  return Response.json(await db.orders.create({ data: body }));
}
```
**Cách sửa:** kiểm tra phiên đăng nhập và quyền sở hữu dữ liệu ở đầu handler hoặc middleware (`right:` / `can:` trong Laravel).

### 5. SQL Injection có phân biệt nguồn dữ liệu (`SQL-INJECTION`)
```php
// HIGH: ghép thẳng input người dùng (L1) vào câu SQL thô
DB::raw("SELECT * FROM users WHERE name = '{$request->input('q')}'");

// INFO (không báo giả HIGH): ghép biến nội bộ trong code
DB::raw("sum({$internal})");
```

---

## Kết quả Benchmark

Chạy trực tiếp bộ benchmark đa ngôn ngữ (`python3 scripts/benchmark.py`) gồm **PHP/Laravel, TypeScript/Next.js/Express, Python/FastAPI, Go, AI/MCP và Multi-tenant** kèm bẫy an toàn:

| Chỉ số | Kết quả |
|---|---|
| **Bắt đúng lỗi thật (Recall)** | **35 / 35 (100.0%)** |
| **Báo nhầm bẫy an toàn (False Positive)** | **0 / 9 (0.0%)** |
| **Unit & Integration Tests** | **21 / 21 passed** |
| **Tự quét chính mình (dogfood)** | **`PASS` · 0 findings** |
| **Quét SaaS thật (~995 file, 308 routes, Laravel + React)** | **`PASS` · 0 CRITICAL / 0 HIGH · 2.28s** |

---

## Cài đặt & Sử dụng nhanh

Chỉ cần **Python 3.10+** — không cần cài bất kỳ thư viện ngoài nào.

```bash
git clone https://github.com/nguyenthanhnhatphat/vibecodesecurity.git
cd vibecodesecurity

# Quét trực tiếp repo (web, API, backend, Flutter, React Native, Android, iOS)
./bin/vibecodesecurity scan /duong/dan/repo

# Quét thẳng file gói ứng dụng di động (không cần cài công cụ ngoài)
./bin/vibecodesecurity scan app-release.apk
./bin/vibecodesecurity scan MyApp.ipa

# Cài lệnh toàn cục (tùy chọn)
pip install -e .
vibecodesecurity scan .
```

### Các lệnh thường dùng

```bash
# Quét nhanh trước commit / trên PR
vibecodesecurity scan . --staged
vibecodesecurity scan . --diff
vibecodesecurity scan . --range main..HEAD

# Xuất nhiều định dạng
vibecodesecurity scan . --format md --lang vi --out report.md
vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json
vibecodesecurity scan . --format sarif --out results.sarif
vibecodesecurity scan . --format html --lang vi --out report.html
vibecodesecurity scan . --format compact

# Thiết lập tương tác (.vibecodesecurity.json + baseline & skill tùy chọn)
vibecodesecurity init .

# Baseline (CI chỉ chặn lỗi MỚI)
vibecodesecurity scan . --save-baseline .vibecodesecurity/baseline.json --baseline-expire-days 90 --fail-on none
vibecodesecurity scan . --baseline .vibecodesecurity/baseline.json --fail-on high

# Điều phối thêm Semgrep / Trivy (nếu máy có cài)
vibecodesecurity scan . --with-semgrep --with-trivy

# Dashboard HTML cục bộ (127.0.0.1), kiểm tra URL thụ động, tự sửa an toàn & MCP Server
vibecodesecurity report . --serve --port 8765
vibecodesecurity check-url https://example.com
vibecodesecurity fix . --out vibecodesecurity-reports/suggested.patch   # mặc định dry-run (thêm --apply để ghi)
vibecodesecurity mcp

# Cài skill AI 1 lệnh
vibecodesecurity install-skill --tool all   # claude | antigravity | codex | all
```

### Phân phối đa nền tảng

- **Docker (không cần cài Python):**
  ```bash
  docker run --rm -v "$PWD:/workspace" ghcr.io/nguyenthanhnhatphat/vibecodesecurity scan . --format html --out report.html
  ```
- **GitHub Action chính thức (`action.yml`):**
  ```yaml
  - uses: nguyenthanhnhatphat/vibecodesecurity@v1
    with:
      format: sarif
      out: vibecodesecurity-results.sarif
      fail-on: high
  ```
- **Homebrew / Scoop / Chocolatey:** xem các manifest sẵn trong [`packaging/homebrew/`](packaging/homebrew/vibecodesecurity.rb), [`packaging/scoop/`](packaging/scoop/vibecodesecurity.json), và [`packaging/chocolatey/`](packaging/chocolatey/vibecodesecurity.nuspec).

### Bỏ qua cảnh báo giả cục bộ

```php
$output = shell_exec($safeConstantCmd); // vibecodesecurity-ignore
```

---

## Tích hợp GitHub Actions (SARIF) & Pre-commit

Xem file mẫu [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml) để đẩy kết quả SARIF thẳng lên tab **Security → Code scanning** của GitHub, hoặc thêm vào `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/nguyenthanhnhatphat/vibecodesecurity
    rev: main
    hooks:
      - id: vibecodesecurity-staged
```

---

## Danh mục Rule

| Nhóm | Rule ID | Ngôn ngữ / Framework |
|---|---|---|
| Secrets & Cấu hình | `HARDCODED-SECRET` · `AUTH-SESSION-LIFECYCLE` · `TLS-VERIFICATION-DISABLED` · `EXPRESS-MISSING-HELMET-OR-CORS` · `INSECURE-COOKIE` · `SENSITIVE-DATA-IN-LOGS` | Tất cả |
| Injection & Deserialization | `SQL-INJECTION` (taint-aware + Python AST) · `NOSQL-INJECTION` · `SSTI` · `LDAP-INJECTION` · `XPATH-INJECTION` · `CRLF-INJECTION` · `LFI-RFI` · `ZIP-SLIP` · `REDOS` · `COMMAND-INJECTION` · `XSS` · `INSECURE-DESERIALIZATION` (`pickle`, `yaml.load`, `unserialize`, `Marshal.load`, `ObjectInputStream`, `eval`) · `SSRF` · `PATH-TRAVERSAL` · `XXE` · `PROTOTYPE-POLLUTION` · `UNRESTRICTED-FILE-UPLOAD` · `OPEN-REDIRECT` | PHP, JS/TS, Python, Go, Ruby, Java |
| Đăng nhập & Mã hóa | `BROKEN-ACCESS-CONTROL` · `AUTHZ-PATH-PARITY` · `JWT-NONE-ALGORITHM` · `TIMING-ATTACK` · `CLICKJACKING` · `CSRF` · `MASS-ASSIGNMENT` · `WEAK-PASSWORD-HASHING` · `WEAK-CRYPTO` · `WEAK-RANDOMNESS` | Laravel, Next.js, Nuxt, Express, FastAPI/Flask, Django, Spring, Rails, Go |
| IaC & CI/CD | `IAC-DOCKER-ROOT-USER` · `IAC-DOCKER-LATEST-TAG` · `IAC-DOCKER-CURL-PIPE-SH` · `IAC-DOCKER-PRIVILEGED` · `IAC-EXPOSED-DB-PORT` · `CI-GHA-PR-TARGET` · `CI-GHA-SCRIPT-INJECTION` | Dockerfile, docker-compose, GitHub Actions |
| Multi-Tenant SaaS | `TENANT-ISOLATION` (`withoutGlobalScope`, job/export/report thiếu lọc tenant, `withoutScopedBindings`) | PHP/Laravel, JS/TS, Python, Go |
| AI / LLM / MCP | `LLM-PROMPT-INJECTION` · `EXCESSIVE-AGENCY` (tool MCP quá quyền & cờ tự duyệt) | JS/TS, Python, Go, PHP |
| Thư viện (SCA) | `VULNERABLE-DEPENDENCY` (`composer audit`, `npm audit`, `pip-audit`, `govulncheck`) | PHP, Node, Python, Go |
| Lỗi code & Bug | `BUG-EMPTY-CATCH` · `BUG-BARE-EXCEPT` · `BUG-DEBUG-ARTIFACT` · `BUG-LOCALHOST-HARDCODED` · `CODE-TODO-MARKER` | Tất cả |
| Xác thực Server & Backend | `SERVER-CLIENT-TRUSTED-PRICE` · `SERVER-RACE-CONDITION-BALANCE` · `SERVER-WEBHOOK-NO-SIGNATURE` · `SERVER-MISSING-RATE-LIMIT` · `SERVER-GRAPHQL-INTROSPECTION` · `SERVER-BIND-ALL-INTERFACES` · `API-SPEC-HTTP-SERVER` · `API-SPEC-NO-SECURITY` · `API-UNBOUNDED-QUERY` · `API-OUTBOUND-NO-TIMEOUT` | PHP/Laravel, JS/TS, Python, Go, OpenAPI/Swagger |
| Bảo mật Frontend & UX | `FRONTEND-SECRET-ENV-PREFIX` · `FRONTEND-TOKEN-IN-LOCALSTORAGE` · `FRONTEND-INLINE-HTML-UNSANITIZED` · `FRONTEND-POSTMESSAGE-NO-ORIGIN` · `FRONTEND-INSECURE-WEBSOCKET` · `FRONTEND-MIXED-CONTENT` · `FRONTEND-REVERSE-TABNABBING` · `FRONTEND-MISSING-CSP-HEADER` · `WEB-COOKIE-INSECURE-FLAG` · `WEB-DIR-LISTING-ENABLED` · `WEB-SERVER-TOKENS-EXPOSED` | React, Next.js, Vue, Angular, Svelte, HTML, Nginx, Vercel, Netlify, Apache |
| Mã độc & Supply-Chain | `MALWARE-WEBSHELL-BACKDOOR` · `MALWARE-OBFUSCATED-PAYLOAD` · `MALWARE-REVERSE-SHELL` · `MALWARE-STEALER-TARGET` · `MALWARE-STEALER-EXFIL` · `MALWARE-CRYPTO-CLIPPER` · `MALWARE-PHP-PREG-EVAL` · `MALWARE-SUPPLY-CHAIN-HOOK` · `MALWARE-VSCODE-AUTORUN` | PHP, JS/TS, Python, Shell, PS1, `package.json`, `setup.py`, `.vscode/tasks.json` |
| Mobile & APK/IPA | `MOBILE-DEBUGGABLE` · `MOBILE-TEST-ONLY` · `MOBILE-CLEARTEXT-TRAFFIC` · `MOBILE-ALLOW-BACKUP` · `MOBILE-EXPORTED-COMPONENT` · `MOBILE-IOS-ATS-DISABLED` · `MOBILE-IOS-FILE-SHARING` · `MOBILE-TLS-PINNING-BYPASS` · `MOBILE-NETWORK-USER-CA` · `MOBILE-OBFUSCATION-DISABLED` · `MOBILE-CLIENT-BYPASS-FLAG` · `MOBILE-INSECURE-STORAGE` · `MOBILE-WEBVIEW-RISK` · `MOBILE-WEBVIEW-DEBUGGING` · `MOBILE-SENSITIVE-FILE-BUNDLED` · `MOBILE-ANDROID-STRINGS-SECRET` · `MOBILE-SOURCE-MAP-EXPOSED` · `MOBILE-UNOBFUSCATED-BUNDLE` · `MOBILE-EMBEDDED-DATABASE` · `MOBILE-NATIVE-DEBUG-SYMBOLS` · `MOBILE-SENSITIVE-ASSET-EXPOSED` · `MOBILE-UNSIGNED-APK` · `MOBILE-MISSING-SSL-PINNING` · `MOBILE-MISSING-INTEGRITY-CHECK` | Android, iOS, Flutter, React Native, `.apk` (AXML), `.ipa` (bplist) |

Kèm bộ checklist AI chuyên sâu trong [`rules/`](rules/):
- [`rules/saas-authz.md`](rules/saas-authz.md)
- [`rules/oms-fintech.md`](rules/oms-fintech.md)
- [`rules/ai-mcp.md`](rules/ai-mcp.md)
- [`rules/mobile-hardening.md`](rules/mobile-hardening.md)
- [`rules/server-frontend-hardening.md`](rules/server-frontend-hardening.md)

---

## Giới hạn

`vibecodesecurity` là lớp phòng thủ đầu tiên, không thay thế đợt kiểm tra bảo mật (pentest) do chuyên gia thực hiện. Nên chạy kết hợp tầng quét tĩnh với skill AI Deep Audit trước mỗi lần release, và thêm `vibecodesecurity-reports/` vào `.gitignore`.

## Đóng góp & Bảo mật

- Đóng góp: xem [CONTRIBUTING.md](CONTRIBUTING.md).
- Báo lỗi bảo mật trong chính công cụ: xem [SECURITY.md](SECURITY.md).

## Ghi công & Giấy phép

Giấy phép **MIT** — Copyright (c) 2026 **Nguyễn Thanh Nhật Phát**.
Ý tưởng lấy cảm hứng từ **Bùi Tấn Việt** (tác giả gốc cũ của `vbsec`).
