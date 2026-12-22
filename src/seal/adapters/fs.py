from __future__ import annotations

import os
from pathlib import Path

BINARY_SNIFF_BYTES = 8192


class PathEscapeError(ValueError):
    """A path resolves outside the scan root."""


class FileTooLargeError(ValueError):
    """A file exceeds the configured size cap."""


def resolve_within_root(root: Path, target: Path) -> Path:
    """Resolve target (relative to root) and require it to stay inside root."""
    # realpath, unlike Path.resolve, does not raise RuntimeError on symlink loops.
    real_root = Path(os.path.realpath(root))
    real_target = Path(os.path.realpath(real_root / target))
    if not real_target.is_relative_to(real_root):
        raise PathEscapeError(f"path escapes scan root: {target}")
    return real_target


def is_binary(path: Path) -> bool:
    with path.open("rb") as handle:
        return b"\x00" in handle.read(BINARY_SNIFF_BYTES)


def read_text(path: Path, max_bytes: int) -> str:
    """Read at most max_bytes as UTF-8; undecodable bytes are replaced."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise FileTooLargeError(f"file exceeds {max_bytes} bytes: {path}")
    return data.decode("utf-8", errors="replace")
