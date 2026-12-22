from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Literal

SkipReason = Literal["symlink_escape", "binary", "too_large", "excluded", "unreadable"]


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    path: str  # POSIX, relative to the scan root
    line: int
    message: str
    remediation: str


@dataclass(frozen=True)
class SkippedFile:
    path: str  # POSIX, relative to the scan root
    reason: SkipReason


@dataclass(frozen=True)
class ScanResult:
    root: Path
    scanned_files: tuple[str, ...]  # POSIX, relative to the scan root
    skipped_files: tuple[SkippedFile, ...]
    findings: tuple[Finding, ...] = ()
