# seal

Seal your repo before you push. Offline pre-push repository and Dockerfile security auditor.

[![CI](https://github.com/sie77e/seal/actions/workflows/ci.yml/badge.svg)](https://github.com/sie77e/seal/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why I built it

A leaked key or a root container is cheap to catch before a push and expensive after it.
`seal` checks for both offline, with zero runtime dependencies, and its exit codes make it
usable in CI.

## Rules Reference

| Rule | Severity | Trigger |
| ---- | -------- | ------- |
| `GITIGNORE001` | HIGH | No root `.gitignore` |
| `GITIGNORE002` | HIGH | `.env` is not ignored, or is re-included by a negation |
| `GITIGNORE003` | MEDIUM | `*.pem` or `*.key` is not ignored |
| `DOCKER001` | HIGH | Base image has no tag or uses `:latest` (digests, `scratch` and earlier stages pass) |
| `DOCKER002` | HIGH | Final stage has no `USER`, or its `USER` is root |
| `DOCKER003` | MEDIUM | `ADD` instruction |
| `DOCKER004` | HIGH | `EXPOSE` includes port 22 |
| `SECRET001` | CRITICAL | Private key block header |
| `SECRET002` | HIGH | AWS access key, GitHub token, `sk-` API key or Slack token format |
| `SECRET003` | HIGH | High-entropy value of 16+ characters assigned to a secret-like name |

Add `# seal:ignore` or `// seal:ignore` to a line to suppress `SECRET*` findings on it.
It does not suppress `GITIGNORE*` or `DOCKER*` findings.

## Architecture & Flow

- `cli.py`: parses arguments and maps results to exit codes.
- `config.py`: typed scan options and allowlist rules.
- `core/scanner.py` + `adapters/fs.py`: orchestrate the scan, discover files safely.
- `core/` rule engines: `.gitignore`, Dockerfile and secret checks.
- `reporters/`: terminal, JSON or Markdown output.

## Quickstart (under 5 minutes)

Requires Python 3.11+. No API keys needed.

```bash
git clone https://github.com/sie77e/seal.git
cd seal
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
seal scan . --format terminal --fail-on low
pytest
ruff check .
```

### CLI

`seal scan <path> [options]`

| Option | Meaning | Environment variable |
| ------ | ------- | -------------------- |
| `--format` | `terminal`, `json` or `markdown` | `SEAL_FORMAT` |
| `--fail-on` | `low`, `medium`, `high`, `critical` or `none` | `SEAL_FAIL_ON` |
| `--max-file-bytes` | Skip files larger than this | `SEAL_MAX_FILE_BYTES` |
| `--exclude GLOB` | Exclude matching paths | |
| `--version` | Print the version | |

| Exit code | Meaning |
| --------- | ------- |
| `0` | No findings at or above the threshold |
| `1` | Findings at or above the threshold |
| `2` | Input or runtime error |

## Sample Output

Real output from a throwaway folder with a `.gitignore` missing `.env`, an insecure
`Dockerfile`, and a randomly generated fake `api_key`.

`seal scan <sample-folder> --format terminal --fail-on low` (exit code `1`):

```text
Discovered: 3
Skipped: 0
Findings: 6
[HIGH] .gitignore:1 - .env is not ignored
    Add a '.env' line and remove any later negation that re-includes it.
[HIGH] Dockerfile:1 - base image 'python:latest' is not pinned
    Use a specific version tag or an @sha256: digest.
[HIGH] Dockerfile:1 - final stage has no USER
    Add a non-root 'USER' instruction to the final stage.
[MEDIUM] Dockerfile:2 - ADD can fetch URLs and unpack archives implicitly
    Use COPY; for remote URLs, download explicitly and verify a checksum.
[HIGH] Dockerfile:3 - SSH port 22 is exposed
    Remove port 22 and use 'docker exec' for shell access.
[HIGH] settings.py:1 - high-entropy value assigned to 'api_key' <redacted:32 chars>
    Load it from the environment, or mark a false positive with 'seal:ignore'.
```

With `--format json`, the report has `discovered`, `skipped` and `findings` keys. One entry
from the same run:

```json
{"rule_id": "DOCKER004", "severity": "HIGH", "path": "Dockerfile", "line": 3, "message": "SSH port 22 is exposed", "remediation": "Remove port 22 and use 'docker exec' for shell access."}
```

## Security & Design Decisions

- Standard library only at runtime.
- `adapters/fs.py` contains paths to the scan root and rejects symlink escapes.
- Secret values are reported as `<redacted:N chars>`, never printed.
- Deterministic exit codes (`0`, `1`, `2`).
- Ruff's `S` security lint rules are enabled.
- CI runs with `contents: read`, scans history with `gitleaks`, and runs `seal` on itself.
- Tests build synthetic tokens at runtime; none are committed.

## Project Structure

| Path | Purpose |
| ---- | ------- |
| `src/seal/` | CLI, config, filesystem adapter, rules and reporters |
| `tests/` | Offline unit and integration tests with synthetic fixtures |
| `.github/` | CI workflow |
| `pyproject.toml` | Packaging, Ruff and pytest configuration |
| `CLAUDE.md` | Project conventions and security boundaries |
| `SECURITY.md` | Supported versions and vulnerability reporting |
| `LICENSE` | MIT License |
| `.env.example` | Example environment variables |
| `.gitignore` | Files kept out of Git |
| `.gitattributes` | Line-ending rules |

## Known Limitations & Roadmap

Current limitations, and the candidates for future work:

- `SECRET003` skips values containing two or more `/`, so some base64 keys can be missed.
- Unquoted calls can be false positives, for example `generate_session_token(user)` assigned
  to a variable named `token`.
- `DOCKER002` flags a final stage that only inherits `USER` from an earlier stage without
  restating it.
- Docker heredocs and custom `# escape=` directives are not parsed.
- The file-symlink escape test is skipped on Windows without symlink privileges; it runs on
  Linux CI.
