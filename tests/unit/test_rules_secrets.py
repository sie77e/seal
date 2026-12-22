from __future__ import annotations

import pytest

from seal.core.models import Finding, Severity
from seal.core.rules_secrets import check_secrets, redact_secret, shannon_entropy

# Every secret-shaped value is assembled at runtime so no scanner flags this file.
RANDOM_VALUE = "".join(["aZ3k", "Qp9x", "Lm2v", "Tn8r", "Wd5y"])
PEM_DASHES = "-" * 5

PROVIDER_TOKENS = {
    "AWS": "".join(["AK", "IA", "Q7XZ" * 4]),
    "AWS temporary": "".join(["AS", "IA", "Q7XZ" * 4]),
    "GitHub": "".join(["gh", "p_", "a1B2c3" * 6]),
    "GitHub fine-grained": "".join(["github", "_pat_", "a1B2_" * 6]),
    "sk-": "".join(["s", "k-", "a1B2-c3_" * 4]),
    "Slack": "".join(["xo", "xb-", "12345-", "abcde"]),
}


def _pem_header(kind: str) -> str:
    return f"{PEM_DASHES}BEGIN {kind}PRIVATE KEY{PEM_DASHES}"


def _rules(findings: list[Finding]) -> list[tuple[int, str]]:
    return [(f.line, f.rule_id) for f in findings]


def _assert_redacted(findings: list[Finding], value: str) -> None:
    for finding in findings:
        assert value not in finding.message + finding.remediation


@pytest.mark.parametrize(("value", "expected"), [("", 0.0), ("aaaaaaaa", 0.0), ("abab", 1.0)])
def test_shannon_entropy_edge_cases(value: str, expected: float) -> None:
    assert shannon_entropy(value) == expected


def test_shannon_entropy_of_mixed_string_is_high() -> None:
    assert shannon_entropy(RANDOM_VALUE) >= 3.5


def test_redact_secret_exposes_no_raw_characters() -> None:
    value = "QXZJ" * 5

    redacted = redact_secret(value)

    assert redacted == "<redacted:20 chars>"
    assert not set(value) & set(redacted)


@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "])
def test_private_key_header_is_critical(kind: str) -> None:
    findings = check_secrets("id_key", f"first\n{_pem_header(kind)}\n")

    assert _rules(findings) == [(2, "SECRET001")]
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].path == "id_key"


def test_private_key_regex_literal_is_ignored() -> None:
    literal = f"{PEM_DASHES}BEGIN (?:RSA |EC )?PRIVATE KEY{PEM_DASHES}"

    assert check_secrets("rules.py", literal) == []


@pytest.mark.parametrize("provider", PROVIDER_TOKENS)
def test_provider_tokens_are_high_and_redacted(provider: str) -> None:
    value = PROVIDER_TOKENS[provider]

    findings = check_secrets("a.txt", f"value is {value} here\r\n")

    assert _rules(findings) == [(1, "SECRET002")]
    assert findings[0].severity is Severity.HIGH
    assert provider.split()[0] in findings[0].message
    assert f"<redacted:{len(value)} chars>" in findings[0].message
    _assert_redacted(findings, value)


@pytest.mark.parametrize(
    "text",
    [
        "".join(["AK", "IA", "Q7XZ" * 3]),  # too short
        "".join(["AK", "IA", "Q7XZ" * 5]),  # too long
        "".join(["ri", "sk-", "assessment-of-the-whole-system"]),  # inside a word
    ],
)
def test_provider_prefix_needs_realistic_length_and_boundaries(text: str) -> None:
    assert check_secrets("a.txt", text) == []


@pytest.mark.parametrize(
    "template",
    [
        "api_key = '{}'",
        'API_KEY="{}"',
        "password: {}",
        '{{"client_secret": "{}"}}',
        "AWS_SECRET_ACCESS_KEY={}",
    ],
)
def test_high_entropy_assignment_is_high_and_redacted(template: str) -> None:
    findings = check_secrets("a.cfg", template.format(RANDOM_VALUE))

    assert _rules(findings) == [(1, "SECRET003")]
    assert findings[0].severity is Severity.HIGH
    _assert_redacted(findings, RANDOM_VALUE)


@pytest.mark.parametrize(
    "value",
    [
        "hello",
        "a" * 30,
        "example_" + RANDOM_VALUE,
        "changeme" + RANDOM_VALUE,
        "placeholder" + RANDOM_VALUE,
        "your_" + RANDOM_VALUE,
        "replace_me" + RANDOM_VALUE,
        "dummy" + RANDOM_VALUE,
        "sample" + RANDOM_VALUE,
        "<" + RANDOM_VALUE + ">",
        "${" + RANDOM_VALUE + "}",
        "{{ " + RANDOM_VALUE + " }}",
        "$MY_LONG_VARIABLE_NAME_9",
        "os.environ['SOME_LONG_NAME_9']",
        "os.getenv('SOME_LONG_NAME_9')",
        "https://host.test/" + RANDOM_VALUE,
        "/etc/app/keys/" + RANDOM_VALUE,
    ],
)
def test_non_secret_values_are_ignored(value: str) -> None:
    assert check_secrets("a.cfg", f'token = "{value}"') == []


def test_ordinary_prose_is_ignored() -> None:
    text = "Hello there! The password policy: passwords must be long and memorable."

    assert check_secrets("README.md", text) == []


@pytest.mark.parametrize(
    "comment", ["# seal:ignore", "// seal:ignore", "#SEAL:IGNORE", "# seal:ignore - test value"]
)
def test_ignore_directive_applies_only_to_its_line(comment: str) -> None:
    line = "token = " + RANDOM_VALUE
    content = "\n".join([f"{line}  {comment}", line, ""])

    assert _rules(check_secrets("a.py", content)) == [(2, "SECRET003")]


def test_ignore_directive_without_comment_marker_does_not_apply() -> None:
    content = f"token = {RANDOM_VALUE}  seal:ignore"

    assert _rules(check_secrets("a.py", content)) == [(1, "SECRET003")]


@pytest.mark.parametrize("first", [PROVIDER_TOKENS["GitHub"], _pem_header("")])
def test_assignment_is_not_reported_twice(first: str) -> None:
    findings = check_secrets("a.cfg", f'token = "{first}"')

    assert len(findings) == 1
    assert findings[0].rule_id != "SECRET003"


def test_one_finding_per_line_and_rule() -> None:
    content = f"{PROVIDER_TOKENS['AWS']} {PROVIDER_TOKENS['Slack']}"

    assert _rules(check_secrets("a.txt", content)) == [(1, "SECRET002")]


def test_env_example_defaults_pass_but_pasted_value_fails() -> None:
    defaults = "SEAL_FORMAT=terminal\nSEAL_FAIL_ON=high\nSEAL_MAX_FILE_BYTES=1048576\n"

    assert check_secrets(".env.example", defaults) == []
    pasted = defaults + "".join(["API_", "KEY=", RANDOM_VALUE, "\n"])
    assert _rules(check_secrets(".env.example", pasted)) == [(4, "SECRET003")]
