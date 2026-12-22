from __future__ import annotations

import json
from pathlib import Path

import pytest

from seal.core.models import Finding, ScanResult, Severity, SkippedFile
from seal.reporters import format_result

FINDING = Finding("X001", Severity.HIGH, "a|b.txt", 3, "bad | <thing>\nnext", "fix\r\nit")


def _result(tmp_path: Path, *findings: Finding) -> ScanResult:
    return ScanResult(tmp_path, ("a|b.txt",), (SkippedFile("c.bin", "binary"),), findings)


def test_terminal_format(tmp_path: Path) -> None:
    finding = Finding("X001", Severity.LOW, "a.txt", 2, "message", "remedy")

    assert format_result(_result(tmp_path, finding), "terminal") == (
        "Discovered: 1\nSkipped: 1\nFindings: 1\n[LOW] a.txt:2 - message\n    remedy"
    )


def test_json_round_trip(tmp_path: Path) -> None:
    assert json.loads(format_result(_result(tmp_path, FINDING), "json")) == {
        "discovered": 1,
        "skipped": 1,
        "findings": [
            {
                "rule_id": "X001",
                "severity": "HIGH",
                "path": "a|b.txt",
                "line": 3,
                "message": "bad | <thing>\nnext",
                "remediation": "fix\r\nit",
            }
        ],
    }


def test_markdown_without_findings(tmp_path: Path) -> None:
    assert format_result(_result(tmp_path), "markdown") == (
        "# seal scan report\n\n- Discovered: 1\n- Skipped: 1\n- Findings: 0\n\n"
        "No security findings."
    )


def test_markdown_table_escapes_cells(tmp_path: Path) -> None:
    lines = format_result(_result(tmp_path, FINDING), "markdown").splitlines()

    assert lines[0] == "# seal scan report"
    assert lines[-3:] == [
        "| Severity | Rule | Location | Message | Remediation |",
        "| --- | --- | --- | --- | --- |",
        "| HIGH | X001 | a\\|b.txt:3 | bad \\| &lt;thing&gt;<br>next | fix<br>it |",
    ]


def test_unknown_format_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="xml"):
        format_result(_result(tmp_path), "xml")
