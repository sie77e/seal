from __future__ import annotations

import json
from dataclasses import asdict

from seal.core.models import ScanResult


def render_json(result: ScanResult) -> str:
    findings = [asdict(f) | {"severity": f.severity.name} for f in result.findings]
    return json.dumps(
        {
            "discovered": len(result.scanned_files),
            "skipped": len(result.skipped_files),
            "findings": findings,
        }
    )
