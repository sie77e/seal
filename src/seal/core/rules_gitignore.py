from __future__ import annotations

from fnmatch import fnmatchcase

from seal.core.models import Finding, Severity

_PATH = ".gitignore"
# Stand-in file names: a key pattern counts only if it matches an arbitrary name.
_KEY_PROBES = {"*.pem": "seal-probe.pem", "*.key": "seal-probe.key"}


def check_gitignore(root_gitignore_content: str | None) -> list[Finding]:
    """Check the root .gitignore text; None means the file does not exist."""
    if root_gitignore_content is None:
        return [
            _finding(
                "GITIGNORE001",
                Severity.HIGH,
                1,
                "no root .gitignore",
                "Add a .gitignore that ignores .env, *.pem and *.key.",
            )
        ]

    rules = _parse(root_gitignore_content)
    findings: list[Finding] = []

    ignored, line = _last_match(rules, ".env")
    if not ignored:
        message = ".env is re-included by a negation" if line else ".env is not ignored"
        findings.append(
            _finding(
                "GITIGNORE002",
                Severity.HIGH,
                line or 1,
                message,
                "Add a '.env' line and remove any later negation that re-includes it.",
            )
        )

    uncovered = [glob for glob, probe in _KEY_PROBES.items() if not _last_match(rules, probe)[0]]
    if uncovered:
        findings.append(
            _finding(
                "GITIGNORE003",
                Severity.MEDIUM,
                1,
                f"private key patterns not ignored: {', '.join(uncovered)}",
                f"Add {' and '.join(uncovered)} to .gitignore and remove negations of them.",
            )
        )
    return findings


def _parse(content: str) -> list[tuple[int, bool, str]]:
    """Return (line number, is negation, pattern) for every active rule."""
    rules = []
    for number, line in enumerate(content.removeprefix("\ufeff").split("\n"), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        pattern = line.rstrip()
        negated = pattern.startswith("!")
        pattern = pattern.removeprefix("!").removeprefix("**/").removeprefix("/")
        rules.append((number, negated, pattern))
    return rules


def _last_match(rules: list[tuple[int, bool, str]], name: str) -> tuple[bool, int | None]:
    """Whether a root file is ignored, and the negation line if one decided otherwise."""
    for number, negated, pattern in reversed(rules):
        if fnmatchcase(name, pattern):
            return (False, number) if negated else (True, None)
    return False, None


def _finding(
    rule_id: str, severity: Severity, line: int, message: str, remediation: str
) -> Finding:
    return Finding(rule_id, severity, _PATH, line, message, remediation)
