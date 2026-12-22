from __future__ import annotations

from seal.core.models import ScanResult


def render_terminal(result: ScanResult) -> str:
    lines = [
        f"Discovered: {len(result.scanned_files)}",
        f"Skipped: {len(result.skipped_files)}",
        f"Findings: {len(result.findings)}",
    ]
    for f in result.findings:
        lines.append(f"[{f.severity.name}] {f.path}:{f.line} - {f.message}")
        lines.append(f"    {f.remediation}")
    return "\n".join(lines)
