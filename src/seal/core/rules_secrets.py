from __future__ import annotations

import math
import re
from collections import Counter

from seal.core.models import Finding, Severity

MIN_SECRET_LENGTH = 16
MIN_SECRET_ENTROPY = 3.5

_IGNORE = re.compile(r"(?:#|//)\s*seal:ignore(?![\w-])", re.IGNORECASE)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_PROVIDERS = tuple(
    (name, re.compile(rf"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])"))
    for name, pattern in (
        ("AWS access key", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}"),
        ("sk- API key", r"sk-[A-Za-z0-9_-]{20,}"),
        ("Slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    )
)
# The optional quote after the name covers quoted keys, as in JSON.
_ASSIGNMENT = re.compile(
    r"(?P<name>password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key"
    r"|client_secret|auth_token|db_password)"
    r"""["']?\s*[:=]\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s"',;]+))""",
    re.IGNORECASE,
)
_ENV_REFERENCE = re.compile(r"\$\{|\{\{|^\$[A-Z_][A-Z0-9_]*$|os\.environ|os\.getenv")
_PLACEHOLDER = re.compile(
    r"(?i:example|changeme|placeholder|your_|replace_me|dummy|sample)|<[^<>]*>"
)


def shannon_entropy(value: str) -> float:
    """Base-2 Shannon entropy in bits per character; 0.0 for an empty string."""
    total = len(value)
    return sum(n / total * math.log2(total / n) for n in Counter(value).values())


def redact_secret(value: str) -> str:
    return f"<redacted:{len(value)} chars>"


def check_secrets(rel_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id: str, severity: Severity, line: int, message: str, remediation: str) -> None:
        findings.append(Finding(rule_id, severity, rel_path, line, message, remediation))

    for line, text in enumerate(content.split("\n"), start=1):
        if _IGNORE.search(text):
            continue
        specific = False

        if _PRIVATE_KEY.search(text):
            specific = True
            add(
                "SECRET001",
                Severity.CRITICAL,
                line,
                "private key block",
                "Remove the key from the repository and rotate it.",
            )

        for provider, pattern in _PROVIDERS:
            if match := pattern.search(text):
                specific = True
                add(
                    "SECRET002",
                    Severity.HIGH,
                    line,
                    f"{provider} {redact_secret(match[0])}",
                    "Revoke the token and load its replacement from the environment.",
                )
                break

        if specific:
            continue
        for match in _ASSIGNMENT.finditer(text):
            value = match["double"] or match["single"] or match["bare"] or ""
            if _looks_secret(value):
                add(
                    "SECRET003",
                    Severity.HIGH,
                    line,
                    f"high-entropy value assigned to '{match['name']}' {redact_secret(value)}",
                    "Load it from the environment, or mark a false positive with 'seal:ignore'.",
                )
                break
    return findings


def _looks_secret(value: str) -> bool:
    if len(value) < MIN_SECRET_LENGTH or shannon_entropy(value) < MIN_SECRET_ENTROPY:
        return False
    if "http://" in value or "https://" in value or value.count("/") > 1:
        return False
    return not (_ENV_REFERENCE.search(value) or _PLACEHOLDER.search(value))
