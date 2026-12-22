from __future__ import annotations

from seal.core.models import ScanResult


def render_markdown(result: ScanResult) -> str:
    lines = [
        "# seal scan report",
        "",
        f"- Discovered: {len(result.scanned_files)}",
        f"- Skipped: {len(result.skipped_files)}",
        f"- Findings: {len(result.findings)}",
        "",
    ]
    if not result.findings:
        lines.append("No security findings.")
    else:
        lines.append("| Severity | Rule | Location | Message | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result.findings:
            cells = (f.severity.name, f.rule_id, f"{f.path}:{f.line}", f.message, f.remediation)
            lines.append(f"| {' | '.join(map(_cell, cells))} |")
    return "\n".join(lines)


def _cell(value: str) -> str:
    # HTML-escape too: a renderer would otherwise hide "<redacted:N chars>" as a tag.
    value = value.replace("\\", "\\\\").replace("|", "\\|")
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "<br>".join(value.splitlines())
