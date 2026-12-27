<h1 align="center">vibecodesecurity — Công cụ quét bảo mật lai cho code AI viết</h1>

<p align="center">
  Kết hợp engine quét tĩnh siêu nhanh (0 token, 0 thư viện ngoài) + skill AI Deep Audit tiết kiệm token cho app SaaS, OMS và AI/MCP.<br>
  Miễn phí · Mã nguồn mở · Giấy phép MIT · Xuất chuẩn SARIF v2.1.0 cho GitHub Security
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/phi%C3%AAn%20b%E1%BA%A3n-v1.3.0-2ea44f" alt="Version 1.3.0">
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
  <img src="docs/images/sample-report.svg" alt="Ảnh xem trước báo cáo vibecodesecurity v1.2" width="840"><br>
  <sub>Báo cáo mẫu kết hợp lỗi OWASP kinh điển, cô lập dữ liệu đa công ty, phân quyền route và bảo mật AI/MCP.</sub>
</p>

---

## Quét nhanh bằng 1 câu cho AI (chỉ cần dán link repo)

Bạn không cần cài đặt trước — chỉ cần nhắn **Claude Code, Codex, Antigravity hoặc Cursor**:

> *"Hãy dựa vào repo https://github.com/nguyenthanhnhatphat/vibecodesecurity để quét lỗ hổng bảo mật cho dự án này và đề xuất cách sửa."*

AI sẽ tự đọc [`AGENTS.md`](AGENTS.md), chạy engine quét tĩnh cục bộ (0 thư viện ngoài, 0 token thừa), chỉ nạp đúng rule pack liên quan rồi kiểm chứng kết quả.

---

## `vibecodesecurity` làm được gì?

- **Chạy ~2 giây, tốn 0 token:** engine Python 3.10+ (không cài thư viện ngoài) dựng sẵn bản đồ bảo mật của repo trước khi AI đọc code.
- **Tự dựng bảng Route × Middleware × Quyền:** hỗ trợ **Laravel**, **Next.js App Router**, **Express / Fastify**, **FastAPI / Flask** — tự tô sáng các route ghi/sửa/xóa và đường phụ (`bulk`, `restore`, `clone`, `copy`, `export`, `import`, `refresh`, `approve`) thiếu kiểm tra quyền.
- **Bắt lỗi đắt nhất của app SaaS & OMS:** lọt dữ liệu giữa các công ty (`withoutGlobalScope()`, `withoutScopedBindings()`, job nền/export/report quên lọc tenant), race condition đơn hàng/tồn kho, lệch kiểm quyền giữa các đường.
- **Bắt lỗi AI & MCP:** prompt injection qua ghi chú/bình luận người dùng, tool MCP nhạy cảm thiếu người thật xác nhận, và schema cho phép LLM tự truyền `confirmed: true`.
- **Tự kiểm tra thư viện lỗ hổng (SCA):** tự chạy `composer audit`, `npm audit` (kể cả thư mục con như `bridge/`), `pip-audit` và `govulncheck` nếu máy có sẵn.
- **Chuẩn CI/CD chuyên nghiệp:** xuất **Markdown (`vi`/`en`)**, **JSON**, **SARIF v2.1.0** (đẩy thẳng lên tab **GitHub Security → Code scanning**) và **compact** (1 dòng/lỗi), hỗ trợ **Baseline** theo nội dung ổn định kèm `--baseline-expire-days`, cấu hình dự án **`.vibecodesecurity.json`**, **`--staged` / `--diff` / `--range`**, **pre-commit hook**, và bỏ qua cục bộ (`// vibecodesecurity-ignore`).
- **Quét AST Python & IaC/CI:** kiểm tra đa dòng bằng Python `ast` (0 thư viện ngoài), cùng các rule cho **Dockerfile**, **docker-compose**, và **GitHub Actions**.
- **Next.js Server Actions & Laravel route đa dòng:** bắt `'use server'` thiếu kiểm tra quyền và xử lý chính xác route Laravel nối dòng `->middleware()`.
- **Tự nháp luật dự án:** sinh `.vibecodesecurity/context.draft.md` tự động từ stack, phân quyền và danh sách route nghi vấn.
- **Chạy hoàn toàn trên máy:** không gửi mã nguồn của bạn lên bất kỳ server ngoài nào.

---

## Vì sao chọn kiến trúc Hybrid (Static + AI)?

| Tiêu chí | Scanner thuần prompt | `vibecodesecurity v1.2` |
|---|---|---|
| Tốc độ trên repo ~1.000 file | Grep chậm, dễ treo ở `build/`/`storage/` | **~2.2 giây** (Python stdlib) |
| Repo mới / chưa có commit đầu (unborn HEAD) | Dễ lỗi `git rev-parse HEAD` | Xử lý gọn (`no-git` / `unborn`) |
| Chi phí token / context LLM | Nạp toàn bộ rule trước khi quét | Quét tĩnh trước, chỉ nạp **đúng rule pack cần thiết** |
| Bảng Route × Quyền | AI tự đoán thủ công | **Tự dựng** (Laravel, Next.js, Express, FastAPI/Flask) |
| AI/MCP & cờ tự duyệt (`confirmed`) | Chỉ có rule chữ | **Detector tĩnh + Checklist AI** |
| Job nền / Export quên lọc tenant | Chỉ có rule chữ | **Detector tĩnh + Checklist AI** |
| Audit thư viện (SCA) | Phải chạy riêng | Tự gọi `composer`, `npm`, `pip-audit`, `govulncheck` |
| Định dạng CI/CD | Markdown + JSON riêng | **SARIF v2.1.0** + JSON + Markdown |
| Quản lý nợ kỹ thuật (Baseline) | Báo lại lỗi cũ mãi mãi | **Baseline JSON** có ngày hết hạn `expires` |

---

## Kiến trúc 3 tầng

```text
Mã nguồn (Repository)
  │
  ▼
[Tầng 1] Engine quét tĩnh (Python stdlib, ~2s, 0 token)
  ├── Duyệt file an toàn (bỏ vendor/node_modules/storage/build/*.map; không lỗi unborn HEAD)
  ├── Quét sink có nhận diện taint L1 (Secrets, SQLi, CmdI, XSS, TLS, HMAC, CORS, Python/Go)
  ├── Tự dựng bảng Route × Middleware × Quyền (Laravel · Next.js · Express · FastAPI/Flask)
  ├── Detector chuyên sâu AI/MCP & Multi-Tenant
  ├── Tự chạy SCA local (composer audit · npm audit · pip-audit · govulncheck)
  ├── Tự nháp .vibecodesecurity/context.draft.md
  └── Baseline theo fingerprint & bỏ qua cục bộ (// vibecodesecurity-ignore)
  │
  ▼
[Tầng 2] AI Deep Audit tiết kiệm token (Claude Code / Antigravity / Codex)
  └── Đọc prescan.json và CHỈ nạp đúng rule pack liên quan:
        • rules/saas-authz.md    (cô lập tenant & kiểm quyền lệch giữa các đường)
        • rules/oms-fintech.md   (race condition, bán vượt tồn, hoàn tiền, đối soát COD)
        • rules/ai-mcp.md        (prompt injection, excessive agency, bảo mật MCP)
  │
  ▼
[Tầng 3] Đầu ra: Markdown (vi/en) · JSON · SARIF v2.1.0 (GitHub Code Scanning)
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
| **Bắt đúng lỗi thật (Recall)** | **30 / 30 (100.0%)** |
| **Báo nhầm bẫy an toàn (False Positive)** | **0 / 8 (0.0%)** |
| **Unit & Integration Tests** | **15 / 15 passed** |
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

# Dashboard HTML cục bộ (chỉ nghe 127.0.0.1) & MCP Server cho AI agent
vibecodesecurity report . --serve --port 8765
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
| Injection & Deserialization | `SQL-INJECTION` (taint-aware + Python AST) · `COMMAND-INJECTION` · `XSS` · `INSECURE-DESERIALIZATION` (`pickle`, `yaml.load`, `unserialize`, `eval`) · `SSRF` · `PATH-TRAVERSAL` · `XXE` · `PROTOTYPE-POLLUTION` · `UNRESTRICTED-FILE-UPLOAD` · `OPEN-REDIRECT` | PHP, JS/TS, Python, Go |
| Đăng nhập & Mã hóa | `BROKEN-ACCESS-CONTROL` · `AUTHZ-PATH-PARITY` · `JWT-NONE-ALGORITHM` · `CSRF` · `MASS-ASSIGNMENT` · `WEAK-PASSWORD-HASHING` · `WEAK-CRYPTO` · `WEAK-RANDOMNESS` | Laravel, Next.js (App Router + Server Actions), Express, FastAPI/Flask |
| IaC & CI/CD | `IAC-DOCKER-ROOT-USER` · `IAC-DOCKER-LATEST-TAG` · `IAC-DOCKER-CURL-PIPE-SH` · `IAC-DOCKER-PRIVILEGED` · `IAC-EXPOSED-DB-PORT` · `CI-GHA-PR-TARGET` · `CI-GHA-SCRIPT-INJECTION` | Dockerfile, docker-compose, GitHub Actions |
| Multi-Tenant SaaS | `TENANT-ISOLATION` (`withoutGlobalScope`, job/export/report thiếu lọc tenant, `withoutScopedBindings`) | PHP/Laravel, JS/TS, Python, Go |
| AI / LLM / MCP | `LLM-PROMPT-INJECTION` · `EXCESSIVE-AGENCY` (tool MCP quá quyền & cờ tự duyệt) | JS/TS, Python, Go, PHP |
| Thư viện (SCA) | `VULNERABLE-DEPENDENCY` (`composer audit`, `npm audit`, `pip-audit`, `govulncheck`) | PHP, Node, Python, Go |
| Lỗi code & Bug | `BUG-EMPTY-CATCH` · `BUG-BARE-EXCEPT` · `BUG-DEBUG-ARTIFACT` · `BUG-LOCALHOST-HARDCODED` · `CODE-TODO-MARKER` | Tất cả |
| Xác thực Server & Backend | `SERVER-CLIENT-TRUSTED-PRICE` · `SERVER-RACE-CONDITION-BALANCE` · `SERVER-WEBHOOK-NO-SIGNATURE` · `SERVER-MISSING-RATE-LIMIT` · `SERVER-GRAPHQL-INTROSPECTION` · `SERVER-BIND-ALL-INTERFACES` | PHP/Laravel, JS/TS, Python, Go |
| Bảo mật Frontend & UX | `FRONTEND-SECRET-ENV-PREFIX` · `FRONTEND-TOKEN-IN-LOCALSTORAGE` · `FRONTEND-INLINE-HTML-UNSANITIZED` · `FRONTEND-MIXED-CONTENT` · `FRONTEND-REVERSE-TABNABBING` · `FRONTEND-MISSING-CSP-HEADER` | React, Next.js, Vue, Angular, Svelte, HTML |
| Mobile & APK/IPA | `MOBILE-DEBUGGABLE` · `MOBILE-TEST-ONLY` · `MOBILE-CLEARTEXT-TRAFFIC` · `MOBILE-ALLOW-BACKUP` · `MOBILE-EXPORTED-COMPONENT` · `MOBILE-IOS-ATS-DISABLED` · `MOBILE-IOS-FILE-SHARING` · `MOBILE-TLS-PINNING-BYPASS` · `MOBILE-OBFUSCATION-DISABLED` · `MOBILE-CLIENT-BYPASS-FLAG` · `MOBILE-INSECURE-STORAGE` · `MOBILE-WEBVIEW-RISK` · `MOBILE-SENSITIVE-FILE-BUNDLED` · `MOBILE-SOURCE-MAP-EXPOSED` · `MOBILE-UNOBFUSCATED-BUNDLE` · `MOBILE-EMBEDDED-DATABASE` · `MOBILE-SENSITIVE-ASSET-EXPOSED` · `MOBILE-UNSIGNED-APK` · `MOBILE-MISSING-SSL-PINNING` · `MOBILE-MISSING-INTEGRITY-CHECK` | Android, iOS, Flutter, React Native, `.apk` (AXML), `.ipa` (bplist) |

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
