from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from seal.adapters import fs
from seal.config import ConfigError, ScanConfig
from seal.core.discovery import discover
from seal.core.models import ScanResult, Severity


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SEAL_FORMAT", "SEAL_FAIL_ON", "SEAL_MAX_FILE_BYTES"):
        monkeypatch.delenv(name, raising=False)


def _write(root: Path, rel: str, data: bytes = b"text\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:
        pytest.skip(f"symlink creation denied: {exc}")


def _scan(root: Path, **kwargs: object) -> ScanResult:
    return discover(ScanConfig.from_sources(root, **kwargs))


def _skipped(result: ScanResult) -> dict[str, str]:
    return {entry.path: entry.reason for entry in result.skipped_files}


def test_files_are_listed_in_sorted_posix_order(tmp_path: Path) -> None:
    for rel in ("b.txt", "a/z.txt", "a.txt", "a/b/c.txt"):
        _write(tmp_path, rel)

    assert _scan(tmp_path).scanned_files == ("a.txt", "a/b/c.txt", "a/z.txt", "b.txt")


def test_default_noise_dirs_are_skipped(tmp_path: Path) -> None:
    for name in (
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    ):
        _write(tmp_path, f"sub/{name}/x.txt")
    _write(tmp_path, "keep.txt")

    assert _scan(tmp_path).scanned_files == ("keep.txt",)


def test_exclude_globs_match_relative_posix_paths(tmp_path: Path) -> None:
    for rel in ("a.log", "deep/b.log", "docs/guide.md", "src/app.py"):
        _write(tmp_path, rel)

    result = _scan(tmp_path, exclude_globs=("**/*.log", "docs/"))

    assert result.scanned_files == ("src/app.py",)
    assert _skipped(result) == {"a.log": "excluded", "deep/b.log": "excluded", "docs": "excluded"}


def test_binary_and_oversized_files_are_skipped(tmp_path: Path) -> None:
    _write(tmp_path, "bin.dat", b"abc\x00def")
    _write(tmp_path, "big.txt", b"x" * 11)
    _write(tmp_path, "exact.txt", b"x" * 10)

    result = _scan(tmp_path, max_file_bytes=10)

    assert result.scanned_files == ("exact.txt",)
    assert _skipped(result) == {"big.txt": "too_large", "bin.dat": "binary"}


def test_unreadable_file_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path, "locked.txt")

    def deny(path: Path) -> bool:
        raise PermissionError("denied")

    monkeypatch.setattr("seal.core.discovery.is_binary", deny)

    assert _skipped(_scan(tmp_path)) == {"locked.txt": "unreadable"}


def test_symlink_escaping_root_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = _write(tmp_path, "outside.txt")
    _symlink(root / "link.txt", outside)

    result = _scan(root)

    assert result.scanned_files == ()
    assert _skipped(result) == {"link.txt": "symlink_escape"}


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows-only")
def test_junctions_are_not_followed_out_of_root_or_in_loops(tmp_path: Path) -> None:
    import _winapi

    root = tmp_path / "root"
    _write(root, "keep.txt")
    _write(tmp_path, "outside/secret.txt")
    _winapi.CreateJunction(os.fspath(tmp_path / "outside"), os.fspath(root / "escape"))
    _winapi.CreateJunction(os.fspath(root), os.fspath(root / "loop"))

    result = _scan(root)

    assert result.scanned_files == ("keep.txt",)
    assert _skipped(result) == {"escape": "symlink_escape"}


def test_resolve_within_root_rejects_traversal(tmp_path: Path) -> None:
    assert fs.resolve_within_root(tmp_path, Path("a/../b")) == tmp_path.resolve() / "b"
    with pytest.raises(fs.PathEscapeError):
        fs.resolve_within_root(tmp_path, Path("../outside"))


def test_read_text_enforces_size_cap(tmp_path: Path) -> None:
    path = _write(tmp_path, "a.txt", "héllo".encode())

    assert fs.read_text(path, max_bytes=6) == "héllo"
    with pytest.raises(fs.FileTooLargeError):
        fs.read_text(path, max_bytes=5)


def test_config_uses_env_fallback_and_explicit_values_win(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SEAL_FORMAT", "json")
    monkeypatch.setenv("SEAL_FAIL_ON", "low")
    monkeypatch.setenv("SEAL_MAX_FILE_BYTES", "42")

    config = ScanConfig.from_sources(tmp_path, fail_on="none")

    assert (config.output_format, config.fail_on, config.max_file_bytes) == ("json", "none", 42)


@pytest.mark.parametrize(
    "kwargs",
    [{"max_file_bytes": 0}, {"max_file_bytes": "abc"}, {"output_format": "xml"}],
)
def test_config_rejects_invalid_values(tmp_path: Path, kwargs: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        ScanConfig.from_sources(tmp_path, **kwargs)


def test_severity_is_ordered() -> None:
    assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
