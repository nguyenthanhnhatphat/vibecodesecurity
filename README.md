# vibecodesecurity

> **Hybrid Security Scanner for Vibe-Coded SaaS, OMS, and AI/MCP Apps**
> Fast deterministic pre-scanner (0 tokens, zero dependencies) + token-efficient AI deep audit skill.

![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python: 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)
![Dependencies: Zero](https://img.shields.io/badge/deps-zero-2ea44f)
![Output: SARIF v2.1.0](https://img.shields.io/badge/SARIF-v2.1.0-orange)

[Tiếng Việt](README.vi.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT License](LICENSE)

## Architecture

```text
Repository
  │
  ▼
[Layer 1] Fast Static Engine (Python stdlib, ~2s, 0 LLM tokens)
  ├── Safe file walker (skips vendor/node_modules/storage/build/*.map; handles unborn HEAD)
  ├── Taint-aware sink scanner (secrets, L1 SQLi, CmdI, XSS, TLS, HMAC, CORS, cookie flags)
  ├── Route × Middleware × Auth Gate Matrix (Laravel routes/*.php)
  ├── Local SCA runner (composer audit & npm audit, incl. nested lockfiles)
  ├── Auto-drafted .vibecodesecurity/context.draft.md
  └── Fingerprint Baseline & inline suppressions (// vibecodesecurity-ignore)
  │
  ▼
[Layer 2] Token-Efficient AI Deep Audit (Claude Code / Antigravity / Codex)
  └── Loads ONLY relevant rule packs: saas-authz.md · oms-fintech.md · ai-mcp.md
  │
  ▼
[Layer 3] Outputs: Markdown (vi/en) · JSON · SARIF v2.1.0 (GitHub Code Scanning)
```

## Quick Start

Requires **Python 3.10+** (zero third-party Python dependencies).

```bash
# Run directly without installing
./bin/vibecodesecurity scan /path/to/repo

# Pre-commit / PR fast modes
./bin/vibecodesecurity scan . --staged
./bin/vibecodesecurity scan . --diff
./bin/vibecodesecurity scan . --range main..HEAD

# Export SARIF for GitHub Security → Code scanning
./bin/vibecodesecurity scan . --format sarif --out results.sarif

# Export JSON for AI Deep Audit
./bin/vibecodesecurity scan . --format json --out vibecodesecurity-reports/prescan.json

# Baseline management (CI fails only on NEW findings)
./bin/vibecodesecurity scan . --save-baseline .vibecodesecurity/baseline.json --fail-on none
./bin/vibecodesecurity scan . --baseline .vibecodesecurity/baseline.json --fail-on high

# One-command AI skill installer
./bin/vibecodesecurity install-skill --tool all   # claude | antigravity | codex | all
```

Or install as a CLI package:

```bash
pip install -e .
vibecodesecurity scan .
```

## Inline Suppressions

Suppress a verified false positive on the same line or the line above:

```php
$output = shell_exec($safeConstantCmd); // vibecodesecurity-ignore
```

## GitHub Actions

See [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml) to upload SARIF results directly to your repository's **Security → Code scanning** tab.

## Acknowledgments & License

MIT License. Concept inspired by **Bùi Tấn Việt** (original creator of `vbsec`).
