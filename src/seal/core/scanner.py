from __future__ import annotations

from pathlib import Path

from seal.adapters.fs import FileTooLargeError, PathEscapeError, read_text, resolve_within_root
from seal.config import ScanConfig
from seal.core.discovery import discover
from seal.core.models import Finding, ScanResult, SkippedFile
from seal.core.rules_docker import check_dockerfile, is_dockerfile_path
from seal.core.rules_gitignore import check_gitignore


def scan_directory(config: ScanConfig) -> ScanResult:
    """Discover files under config.root and run the rules on them."""
    result = discover(config)
    findings: list[Finding] = []
    unreadable: set[str] = set()

    def read(rel: str) -> str:
        return read_text(
            resolve_within_root(result.root, Path(rel)), max_bytes=config.max_file_bytes
        )

    # Read directly, not from scanned_files: an excluded or binary (e.g. UTF-16)
    # .gitignore still exists and must not be reported as missing.
    try:
        findings += check_gitignore(read(".gitignore"))
    except FileNotFoundError:
        findings += check_gitignore(None)
    except (FileTooLargeError, PathEscapeError):
        pass  # discover() already lists it in skipped_files
    except OSError:
        unreadable.add(".gitignore")

    for rel in result.scanned_files:
        if is_dockerfile_path(rel):
            try:
                findings += check_dockerfile(rel, read(rel))
            except OSError:
                unreadable.add(rel)

    skipped = [item for item in result.skipped_files if item.path not in unreadable]
    skipped += [SkippedFile(rel, "unreadable") for rel in unreadable]
    return ScanResult(
        root=result.root,
        scanned_files=tuple(rel for rel in result.scanned_files if rel not in unreadable),
        skipped_files=tuple(sorted(skipped, key=lambda item: item.path)),
        findings=tuple(sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))),
    )
