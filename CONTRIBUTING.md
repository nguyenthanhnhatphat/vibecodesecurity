# Contributing to vibecodesecurity

Contributions are welcome! Here's how to keep the project fast, clean, and zero-dependency.

## Principles
1. **Zero third-party Python dependencies** in the core scanner (`src/vibecodesecurity/`). Use Python 3.10+ stdlib only.
2. **Low noise over greedy regexes:** every new detection rule must come with both a **vulnerable case** and a **safe decoy case** in `tests/test_scanner.py`.
3. **Bilingual docs:** keep `README.md` (English) and `README.vi.md` (Vietnamese) aligned when adding CLI flags or features.

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```

## Submitting a Pull Request
1. Fork the repository and create a feature branch.
2. Add or update rules, rule packs (`rules/*.md`), and tests.
3. Verify tests pass and no secrets or local reports are committed.
4. Open a PR explaining the vulnerability class, false-positive guard, and test coverage.
