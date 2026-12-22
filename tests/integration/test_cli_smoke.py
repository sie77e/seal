from __future__ import annotations

import json
from pathlib import Path

import pytest

from seal import __version__
from seal.cli import exit_code_for_findings, main
from seal.config import ScanConfig
from seal.core.models import Finding, Severity
from seal.core.scanner import scan_directory

SAFE_GITIGNORE = ".env\n*.pem\n*.key\n"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SEAL_FORMAT", "SEAL_FAIL_ON", "SEAL_MAX_FILE_BYTES"):
        monkeypatch.delenv(name, raising=False)


def test_json_output_reports_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    (tmp_path / "b.log").write_text("b", encoding="utf-8")
    (tmp_path / "c.tmp").write_text("c", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")

    code = main(
        ["scan", str(tmp_path), "--format", "json", "--exclude", "*.log", "--exclude", "*.tmp"]
    )

    assert code == 0
    assert json.loads(capsys.readouterr().out) == {"discovered": 2, "skipped": 2, "findings": []}


def test_text_output_reports_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")

    assert main(["scan", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "Discovered: 1\nSkipped: 0\nFindings: 0\n"


@pytest.mark.parametrize("extra", [["--fail-on", "bogus"], ["--max-file-bytes", "-1"]])
def test_invalid_option_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    assert main(["scan", str(tmp_path), *extra]) == 2
    err = capsys.readouterr().err
    assert err.startswith("seal: error:")
    assert "Traceback" not in err


def test_invalid_env_var_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SEAL_FAIL_ON", "bogus")

    assert main(["scan", str(tmp_path)]) == 2
    assert "bogus" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["missing", "file.txt"])
def test_missing_or_non_directory_root_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")

    assert main(["scan", str(tmp_path / name)]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_runtime_error_exits_2_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(config: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr("seal.cli.scan_directory", fail)

    assert main(["scan", str(tmp_path)]) == 2
    assert capsys.readouterr().err == "seal: error: denied\n"


@pytest.mark.parametrize("argv", [["--version"], ["scan", "--version"]])
def test_version(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)

    assert exc.value.code == 0
    assert capsys.readouterr().out == f"seal {__version__}\n"


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("low", 1), ("medium", 1), ("high", 0), ("critical", 0), ("none", 0)],
)
def test_exit_code_for_findings(fail_on: str, expected: int) -> None:
    finding = Finding("X001", Severity.MEDIUM, "a.txt", 1, "message", "fix it")

    assert exit_code_for_findings([finding], fail_on) == expected
    assert exit_code_for_findings([], fail_on) == 0


@pytest.mark.parametrize(
    ("gitignore", "fail_on", "expected"),
    [
        (SAFE_GITIGNORE, "high", 0),
        ("*.pem\n*.key\n", "high", 1),
        (".env\n", "high", 0),
        (".env\n", "medium", 1),
        (None, "none", 0),
    ],
)
def test_scan_exit_codes(
    tmp_path: Path, gitignore: str | None, fail_on: str, expected: int
) -> None:
    if gitignore is not None:
        (tmp_path / ".gitignore").write_text(gitignore, encoding="utf-8")

    assert main(["scan", str(tmp_path), "--fail-on", fail_on]) == expected


def test_json_findings_schema_and_order(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "Dockerfile").write_text(
        "FROM python\nEXPOSE 22\nADD a /a\n", encoding="utf-8"
    )

    assert main(["scan", str(tmp_path), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)

    assert set(report) == {"discovered", "skipped", "findings"}
    assert (report["discovered"], report["skipped"]) == (1, 0)
    keys = {"rule_id", "severity", "path", "line", "message", "remediation"}
    assert all(set(item) == keys for item in report["findings"])
    assert [(f["path"], f["line"], f["rule_id"], f["severity"]) for f in report["findings"]] == [
        (".gitignore", 1, "GITIGNORE001", "HIGH"),
        ("svc/Dockerfile", 1, "DOCKER001", "HIGH"),
        ("svc/Dockerfile", 1, "DOCKER002", "HIGH"),
        ("svc/Dockerfile", 2, "DOCKER004", "HIGH"),
        ("svc/Dockerfile", 3, "DOCKER003", "MEDIUM"),
    ]


def test_terminal_output_lists_findings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path), "--format", "terminal"]) == 1
    lines = capsys.readouterr().out.splitlines()

    assert lines[:3] == ["Discovered: 0", "Skipped: 0", "Findings: 1"]
    assert lines[3].startswith("[HIGH] .gitignore:1 - ")
    assert lines[4].startswith("    ")


@pytest.mark.parametrize("output_format", ["terminal", "json", "markdown"])
@pytest.mark.parametrize(("suffix", "expected"), [("", 1), ("  # seal:ignore", 0)])
def test_secret_is_reported_redacted_or_suppressed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    output_format: str,
    suffix: str,
    expected: int,
) -> None:
    value = "".join(["gh", "p_", "a1B2c3" * 6])
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")
    (tmp_path / "app.py").write_text(f"KEY = '{value}'{suffix}\n", encoding="utf-8")

    assert main(["scan", str(tmp_path), "--format", output_format]) == expected
    captured = capsys.readouterr()

    assert value not in captured.out + captured.err
    assert ("SECRET002" in captured.out or "app.py:1" in captured.out) == bool(expected)


def test_each_discovered_file_is_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python\n", encoding="utf-8")
    reads: list[str] = []

    def spy(path: Path, max_bytes: int) -> str:
        reads.append(path.name)
        return path.read_text(encoding="utf-8")

    monkeypatch.setattr("seal.core.scanner.read_text", spy)
    scan_directory(ScanConfig.from_sources(tmp_path, env={}))

    assert sorted(reads) == [".gitignore", "Dockerfile"]


def test_excluded_dockerfile_is_not_checked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python\n", encoding="utf-8")

    assert main(["scan", str(tmp_path), "--exclude", "Dockerfile"]) == 0


def test_oversized_gitignore_is_skipped_not_reported_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")

    assert main(["scan", str(tmp_path), "--format", "json", "--max-file-bytes", "4"]) == 0
    assert json.loads(capsys.readouterr().out) == {"discovered": 0, "skipped": 1, "findings": []}


def test_read_error_is_recorded_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".gitignore").write_text(SAFE_GITIGNORE, encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python\n", encoding="utf-8")

    def fail(path: Path, max_bytes: int) -> str:
        raise PermissionError("denied")

    monkeypatch.setattr("seal.core.scanner.read_text", fail)
    result = scan_directory(ScanConfig.from_sources(tmp_path, env={}))

    assert result.scanned_files == ()
    assert [(s.path, s.reason) for s in result.skipped_files] == [
        (".gitignore", "unreadable"),
        ("Dockerfile", "unreadable"),
    ]
    assert result.findings == ()
