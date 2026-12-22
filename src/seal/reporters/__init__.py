from __future__ import annotations

from seal.core.models import ScanResult
from seal.reporters.json_reporter import render_json
from seal.reporters.markdown import render_markdown
from seal.reporters.terminal import render_terminal

_RENDERERS = {"terminal": render_terminal, "json": render_json, "markdown": render_markdown}


def format_result(result: ScanResult, output_format: str) -> str:
    try:
        render = _RENDERERS[output_format]
    except KeyError:
        raise ValueError(f"unknown output format: {output_format!r}") from None
    return render(result)
