# Private & Community Rules

## Why Open-Source Scanning Stays Safe (Kerckhoffs's Principle)
Using a public scanner does **not** let attackers predict or bypass your deployed defenses when:
1. Your **team-specific detection rules** live in a private, gitignored file (`.vibecodesecurity/private-rules.json`) or CI secret.
2. Your **runtime secrets & keys** (SPKI pin hashes, HMAC keys, signing cert hashes, attestation nonces) are unique per app.
3. Your **real authorization, pricing, licensing, and integrity checks** run strictly on your private backend.

## Private Rule Pack (`.vibecodesecurity/private-rules.json`)
`vibecodesecurity` automatically loads `.vibecodesecurity/private-rules.json` if present (and it is listed in `.gitignore` so it is never accidentally committed):

```json
{
  "rules": [
    {
      "id": "INTERNAL-FORBIDDEN-BYPASS",
      "severity": "CRITICAL",
      "cwe": "CWE-862",
      "pattern": "ALLOW_INTERNAL_DEV_LICENSE",
      "extensions": [".ts", ".tsx", ".js"],
      "title": "Internal bypass flag detected",
      "message": "Do not ship internal license bypass flags to production.",
      "fix": "Remove the flag and enforce licensing server-side."
    }
  ]
}
```

You can also pass an explicit file path:
```bash
vibecodesecurity scan . --private-rules /path/to/team-rules.json
```

## Contributing Community Rules
Share reusable, non-proprietary rules in `rules/community/` as JSON files — no Python edits required! See `rules/community/README.md` and `rules/community/example-rule.json` for a working template.
