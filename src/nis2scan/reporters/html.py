from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from nis2scan.models import Finding, Severity, Suppression

_env = Environment(
    loader=PackageLoader("nis2scan.reporters", "templates"),
    autoescape=select_autoescape(["html"]),
)


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev.value: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def render_report(
    findings: list[Finding],
    scan_path: Path,
    resource_count: int,
    check_count: int,
    suppressed: Sequence[Suppression] = (),
) -> str:
    findings_by_area: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_area.setdefault(finding.nis2.area, []).append(finding)

    template = _env.get_template("report.html.jinja")
    return template.render(
        scan_path=str(scan_path),
        resource_count=resource_count,
        check_count=check_count,
        findings_by_area=findings_by_area,
        severity_counts=_severity_counts(findings),
        total=len(findings),
        suppressed=list(suppressed),
    )


def write_report(
    findings: list[Finding],
    path: Path,
    scan_path: Path,
    resource_count: int,
    check_count: int,
    suppressed: Sequence[Suppression] = (),
) -> None:
    html = render_report(findings, scan_path, resource_count, check_count, suppressed)
    path.write_text(html, encoding="utf-8")
