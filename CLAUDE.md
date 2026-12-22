# seal

Offline pre-push repository and Dockerfile security auditor (Python 3.11+ CLI, zero runtime dependencies).

## Architecture
- `src/seal/cli.py`: argparse entrypoint and exit codes (`0` clean, `1` findings >= threshold, `2` input/runtime error).
- `src/seal/config.py`: typed dataclasses for scan options and allowlist rules.
- `src/seal/adapters/fs.py`: safe path containment checks, size limits, and binary skipping.
- `src/seal/core/`: pure domain logic (discovery, ignore matching, rule engines, scanner orchestration).
- `src/seal/reporters/`: terminal table, JSON, and Markdown formatters.
- `tests/`: deterministic offline pytest suite with synthetic fixtures only.

## Commands
- Install (editable + dev): `pip install -e ".[dev]"`
- Lint & format check: `ruff check . && ruff format --check .`
- Tests: `pytest`
- Smoke run: `seal scan . --format terminal`
- Secret check (pre-push): `gitleaks detect --source . --verbose`

## Security Boundaries & Rules
- Pure Python stdlib for runtime dependencies; do not add third-party runtime packages without approval.
- Never use `shell=True` in `subprocess`; resolve paths and block traversal outside the scan root.
- Never put real or production-shaped API keys in tests; construct synthetic tokens dynamically at runtime.
- Never swallow exceptions silently; expected user errors must return exit code `2` with a clear message.
- Only edit files inside the current milestone scope. No unrequested refactors or unrelated edits.
