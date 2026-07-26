from __future__ import annotations

import json

from nis2scan.models import Finding


def render_findings(findings: list[Finding]) -> str:
    """Machine-stable JSON: a plain list of findings, one object per finding."""
    return json.dumps([f.model_dump(mode="json") for f in findings], indent=2)
