# Community Rules

Contribute reusable static detection rules as JSON files — no Python code changes required!

## Format

Each file contains a JSON object with a `rules` array:

```json
{
  "rules": [
    {
      "id": "COMMUNITY-EXAMPLE-DEBUG",
      "severity": "MEDIUM",
      "cwe": "CWE-489",
      "pattern": "\\bconsole\\.trace\\s*\\(",
      "extensions": [".js", ".ts", ".jsx", ".tsx"],
      "title": "Leftover console.trace() call",
      "message": "console.trace() can leak stack traces and internal arguments in production.",
      "fix": "Remove console.trace() before shipping to production."
    }
  ]
}
```

## How to Run a Community or Private Rule Pack

```bash
vibecodesecurity scan . --private-rules rules/community/example-rule.json
```

For internal/proprietary team rules you do **not** want to commit publicly, save them to `.vibecodesecurity/private-rules.json` (gitignored) and `vibecodesecurity` will load them automatically.
