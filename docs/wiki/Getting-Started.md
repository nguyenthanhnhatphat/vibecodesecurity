# Getting Started

`vibecodesecurity` requires only **Python 3.10+** with **zero third-party Python dependencies**.

## Installation Options

### 1. Direct Clone (Recommended for quick scans)
```bash
git clone https://github.com/nguyenthanhnhatphat/vibecodesecurity.git
cd vibecodesecurity
./bin/vibecodesecurity scan /path/to/your-repo
```

### 2. Editable Global CLI Install
```bash
pip install -e .
vibecodesecurity version
```

### 3. Docker (No Python required)
```bash
docker run --rm -v "$PWD:/workspace" \
  ghcr.io/nguyenthanhnhatphat/vibecodesecurity scan . --format html --out report.html
```

### 4. GitHub Action
```yaml
- uses: nguyenthanhnhatphat/vibecodesecurity@v1
  with:
    format: sarif
    out: vibecodesecurity-results.sarif
    fail-on: high
```

### 5. Package Manager Manifests (macOS / Linux / Windows)
- **Homebrew:** `packaging/homebrew/vibecodesecurity.rb`
- **Scoop:** `packaging/scoop/vibecodesecurity.json`
- **Chocolatey:** `packaging/chocolatey/vibecodesecurity.nuspec`

## Interactive Project Setup
Initialize a repository with `.vibecodesecurity.json`, an optional 90-day baseline, and AI skill installation:

```bash
vibecodesecurity init .
# Or accept defaults non-interactively:
vibecodesecurity init . --yes
```

## Example `.vibecodesecurity.json`
```json
{
  "fail_on": "high",
  "ignore_paths": ["tests", "docs", "fixtures"],
  "disabled_rules": ["CODE-TODO-MARKER"],
  "sanitizers": ["cleanText", "sanitizeRichHtml"]
}
```

## Common Scan Commands
```bash
# Scan a repository and produce an interactive HTML report
vibecodesecurity scan . --format html --lang en --out report.html

# Scan compiled Android APK or iOS IPA directly (binary AXML & bplist00 supported)
vibecodesecurity scan app-release.apk
vibecodesecurity scan MyApp.ipa

# Scan only staged or changed files
vibecodesecurity scan . --staged --format compact
vibecodesecurity scan . --diff
vibecodesecurity scan . --range main..HEAD

# Optional local orchestration with Semgrep / Trivy (if installed)
vibecodesecurity scan . --with-semgrep --with-trivy

# Local HTML dashboard bound strictly to 127.0.0.1
vibecodesecurity report . --serve --port 8765

# Passive HTTP header, cookie, and CORS check on a live website
vibecodesecurity check-url https://example.com
```
