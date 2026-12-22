from __future__ import annotations

import pytest

from seal.core.models import Finding, Severity
from seal.core.rules_gitignore import check_gitignore

SAFE_KEYS = "*.pem\n*.key\n"


def _summary(findings: list[Finding]) -> list[tuple[str, Severity, str, int]]:
    return [(f.rule_id, f.severity, f.path, f.line) for f in findings]


def test_missing_gitignore() -> None:
    findings = check_gitignore(None)

    assert _summary(findings) == [("GITIGNORE001", Severity.HIGH, ".gitignore", 1)]
    assert findings[0].remediation


@pytest.mark.parametrize(
    "rule", [".env", "/.env", "**/.env", ".env*", "*.env", ".env  ", "\ufeff.env"]
)
def test_env_covered(rule: str) -> None:
    assert check_gitignore(f"{rule}\n{SAFE_KEYS}") == []


@pytest.mark.parametrize("rule", ["# .env", "  # .env", ".env.*", "  .env", ".env/", "a/.env"])
def test_env_not_covered(rule: str) -> None:
    findings = check_gitignore(f"{rule}\n{SAFE_KEYS}")

    assert _summary(findings) == [("GITIGNORE002", Severity.HIGH, ".gitignore", 1)]
    assert findings[0].remediation


@pytest.mark.parametrize("negation", ["!.env", "!/.env", "!**/.env", "!*.env"])
def test_env_negated_reports_negation_line(negation: str) -> None:
    findings = check_gitignore(f".env\n{SAFE_KEYS}\n{negation}\n")

    assert _summary(findings) == [("GITIGNORE002", Severity.HIGH, ".gitignore", 5)]


@pytest.mark.parametrize("content", [".env\n!.env.example\n", "!.env\n.env\n"])
def test_env_safe_negations(content: str) -> None:
    assert check_gitignore(content + SAFE_KEYS) == []


@pytest.mark.parametrize(
    ("rules", "uncovered"),
    [
        ("", ["*.pem", "*.key"]),
        ("*.pem\n", ["*.key"]),
        ("*.key\n", ["*.pem"]),
        ("*.pem\n*.key\n!*.pem\n", ["*.pem"]),
        ("server.pem\n*.key\n", ["*.pem"]),
    ],
)
def test_private_keys_uncovered(rules: str, uncovered: list[str]) -> None:
    findings = check_gitignore(f".env\n{rules}")

    assert _summary(findings) == [("GITIGNORE003", Severity.MEDIUM, ".gitignore", 1)]
    assert [p for p in ("*.pem", "*.key") if p in findings[0].message] == uncovered
    assert findings[0].remediation


@pytest.mark.parametrize("rules", ["**/*.pem\n/*.key\n", "*.pem\n*.key\n!public.pem\n"])
def test_private_keys_covered(rules: str) -> None:
    assert check_gitignore(f".env\n{rules}") == []
