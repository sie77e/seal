from __future__ import annotations

import os
import stat
from fnmatch import fnmatchcase
from pathlib import Path

from seal.adapters.fs import PathEscapeError, is_binary, resolve_within_root
from seal.config import ScanConfig
from seal.core.models import ScanResult, SkippedFile, SkipReason

DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)


def discover(config: ScanConfig) -> ScanResult:
    """List scannable files under config.root. An unreadable root raises OSError."""
    root = Path(os.path.realpath(config.root))
    scanned: list[str] = []
    skipped: list[SkippedFile] = []

    def skip(rel: str, reason: SkipReason) -> None:
        skipped.append(SkippedFile(rel, reason))

    def visit(entry: os.DirEntry[str], directory: Path, rel: str) -> None:
        if entry.name in DEFAULT_SKIP_DIRS and entry.is_dir():
            return
        path = directory / entry.name
        try:
            real = resolve_within_root(root, path)
            info = real.stat()
            is_dir = stat.S_ISDIR(info.st_mode)
            if _is_excluded(rel, is_dir, config.exclude_globs):
                skip(rel, "excluded")
            elif is_dir:
                # Never follow symlinks or junctions: in-root targets are walked anyway.
                if real == path:
                    walk(path, f"{rel}/")
            elif not stat.S_ISREG(info.st_mode):
                skip(rel, "unreadable")
            elif info.st_size > config.max_file_bytes:
                skip(rel, "too_large")
            elif is_binary(real):
                skip(rel, "binary")
            else:
                scanned.append(rel)
        except PathEscapeError:
            skip(rel, "symlink_escape")
        except OSError:
            skip(rel, "unreadable")

    def walk(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as entries:
            children = list(entries)
        for entry in children:
            visit(entry, directory, prefix + entry.name)

    walk(root, "")
    return ScanResult(
        root=root,
        scanned_files=tuple(sorted(scanned)),
        skipped_files=tuple(sorted(skipped, key=lambda item: item.path)),
    )


def _is_excluded(rel: str, is_dir: bool, globs: tuple[str, ...]) -> bool:
    for glob in globs:
        if glob.endswith("/") and not is_dir:
            continue
        pattern = glob.rstrip("/")
        # A leading "**/" also matches at the root.
        if fnmatchcase(rel, pattern) or fnmatchcase(rel, pattern.removeprefix("**/")):
            return True
    return False
