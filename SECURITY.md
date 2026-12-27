# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `vibecodesecurity` itself (for example, command injection, unsafe path handling, or secret leakage in reports), please **do not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories (under the repository's **Security → Advisories** tab).

## Scope Notes
- `vibecodesecurity` runs locally against your source tree and never uploads your code to any external server.
- Local dependency audits (`composer audit`, `npm audit`) use your installed package managers and can be disabled with `--no-sca`.
- Always add `vibecodesecurity-reports/` to your project's `.gitignore` so scan reports are not accidentally committed.
