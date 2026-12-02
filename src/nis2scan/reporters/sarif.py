"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from nis2scan import __version__
from nis2scan.models import Check, Finding, Severity, Suppression

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO_URI = "https://github.com/MrNeto17/nis2scan"

_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
}
# GitHub maps `security-severity` to its own critical/high/medium/low buckets.
_SECURITY_SEVERITY = {
    Severity.critical: "9.5",
    Severity.high: "8.0",
    Severity.medium: "5.5",
    Severity.low: "3.0",
}


def _uri(path: Path) -> str:
    """Path relative to the working directory (= repo root in CI), POSIX-style."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_uri()


def _rule(check: Check) -> dict[str, Any]:
    return {
        "id": check.id,
        "name": check.id.replace("-", ""),
        "shortDescription": {"text": check.title},
        "fullDescription": {
            "text": f"{check.title} — NIS2 Art. {check.nis2.article} ({check.nis2.area})"
        },
        "help": {"text": check.remediation.strip()},
        "defaultConfiguration": {"level": _LEVEL[check.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[check.severity],
            "tags": ["security", "nis2", f"NIS2 Art. {check.nis2.article}", check.nis2.area],
        },
    }


def _result(finding: Finding, rule_index: dict[str, int]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": finding.check_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": f"{finding.title} ({finding.resource})"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(finding.source_file)},
                    "region": {"startLine": finding.line},
                }
            }
        ],
        "properties": {"security-severity": _SECURITY_SEVERITY[finding.severity]},
    }
    if finding.check_id in rule_index:
        result["ruleIndex"] = rule_index[finding.check_id]
    return result


def render_sarif(
    findings: list[Finding], checks: list[Check], suppressed: Sequence[Suppression] = ()
) -> str:
    rules = [_rule(c) for c in checks]
    rule_index = {c.id: i for i, c in enumerate(checks)}

    results = [_result(f, rule_index) for f in findings]
    for item in suppressed:
        result = _result(item.finding, rule_index)
        result["suppressions"] = [{"kind": "external", "justification": item.reason}]
        results.append(result)

    log = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "nis2scan",
                        "version": __version__,
                        "informationUri": _INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)


def write_sarif(
    findings: list[Finding],
    checks: list[Check],
    path: Path,
    suppressed: Sequence[Suppression] = (),
) -> None:
    path.write_text(render_sarif(findings, checks, suppressed), encoding="utf-8")
