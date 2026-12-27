# vibecodesecurity

> **Công cụ quét bảo mật lai (Hybrid) cho app SaaS, OMS và AI/MCP**
> Kết hợp tầng quét tĩnh siêu nhanh (0 token, 0 thư viện ngoài) + AI Deep Audit tiết kiệm token.

![License: MIT](https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-MIT-blue)
![Python: 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)
![Dependencies: Zero](https://img.shields.io/badge/th%C6%B0%20vi%E1%BB%87n%20ngo%C3%A0i-0-2ea44f)
![Output: SARIF v2.1.0](https://img.shields.io/badge/SARIF-v2.1.0-orange)

[English](README.md) · [Đóng góp](CONTRIBUTING.md) · [Bảo mật](SECURITY.md) · [Giấy phép MIT](LICENSE)

## Kiến trúc 3 tầng

```text
Mã nguồn (Repository)
  │
  ▼
[Tầng 1] Engine quét tĩnh (Python stdlib, ~2s, 0 token)
  ├── Duyệt file an toàn (bỏ vendor/node_modules/storage/build/*.map; không lỗi unborn HEAD)
  ├── Quét sink có nhận diện nguồn dữ liệu L1 (secrets, SQLi, CmdI, XSS, TLS, HMAC, CORS, cookie)
  ├── Tự dựng bảng Route × Middleware × Quyền (Laravel routes/*.php)
  ├── Tự chạy kiểm tra thư viện local (composer audit & npm audit, kể cả thư mục con)
  ├── Tự nháp .vibecodesecurity/context.draft.md
  └── Baseline theo fingerprint & bỏ qua cục bộ (// vibecodesecurity-ignore)
  │
  ▼
[Tầng 2] AI Deep Audit tiết kiệm token (Claude Code / Antigravity / Codex)
  └── Chỉ nạp đúng rule pack liên quan: saas-authz.md · oms-fintech.md · ai-mcp.md
  │
  ▼
[Tầng 3] Đầu ra: Markdown (vi/en) · JSON · SARIF v2.1.0 (GitHub Code Scanning)
```

## Sử dụng nhanh

Chỉ cần **Python 3.10+** (không cần cài thư viện ngoài):

```bash
# Quét trực tiếp
./bin/vibecodesecurity scan /duong/dan/repo

# Quét nhanh theo Git diff / pre-commit / khoảng commit
./bin/vibecodesecurity scan . --staged
./bin/vibecodesecurity scan . --diff
./bin/vibecodesecurity scan . --range main..HEAD

# Xuất SARIF cho GitHub Security → Code scanning
./bin/vibecodesecurity scan . --format sarif --out results.sarif

# Xuất JSON cho AI Deep Audit
./bin/vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json

# Baseline (CI chỉ chặn lỗi MỚI)
./bin/vibecodesecurity scan . --save-baseline .vibecodesecurity/baseline.json --fail-on none
./bin/vibecodesecurity scan . --baseline .vibecodesecurity/baseline.json --fail-on high

# Cài skill AI 1 lệnh cho Claude Code / Antigravity / Codex
./bin/vibecodesecurity install-skill --tool all
```

## Bỏ qua cảnh báo giả cục bộ (Inline ignore)

Thêm `vibecodesecurity-ignore` ngay trên dòng đó hoặc dòng ngay trước:

```php
$output = shell_exec($safeConstantCmd); // vibecodesecurity-ignore
```

## Ghi công & Giấy phép

Phát hành theo giấy phép **MIT**. Ý tưởng lấy cảm hứng từ **Bùi Tấn Việt** (tác giả gốc cũ của `vbsec`).
