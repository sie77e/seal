from __future__ import annotations

import json
from pathlib import Path

import pytest

from seal import __version__
from seal.cli import exit_code_for_findings, main
from seal.core.models import Finding, Severity


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SEAL_FORMAT", "SEAL_FAIL_ON", "SEAL_MAX_FILE_BYTES"):
        monkeypatch.delenv(name, raising=False)


def test_json_output_reports_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    (tmp_path / "b.log").write_text("b", encoding="utf-8")
    (tmp_path / "c.tmp").write_text("c", encoding="utf-8")

    code = main(
        ["scan", str(tmp_path), "--format", "json", "--exclude", "*.log", "--exclude", "*.tmp"]
    )

    assert code == 0
    assert json.loads(capsys.readouterr().out) == {"discovered": 1, "skipped": 2}


def test_text_output_reports_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "Discovered: 0\nSkipped: 0\n"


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

    monkeypatch.setattr("seal.cli.discover", fail)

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
