"""End-to-end scan: parse → evaluate → apply config and inline suppressions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from nis2scan import suppress
from nis2scan.config import Config
from nis2scan.engine import evaluate, make_finding
from nis2scan.models import Check, Finding, ParseIssue, Suppression
from nis2scan.parsers import ansible as ansible_parser
from nis2scan.parsers import terraform as terraform_parser


@dataclass
class ScanResult:
    checks: list[Check]
    resource_count: int
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Suppression] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def scan(path: Path, checks: list[Check], config: Config | None = None) -> ScanResult:
    config = config or Config()
    suppress.clear_cache()

    warnings = []
    known_ids = {c.id for c in checks}
    for check_id in [*config.skip_checks, *config.severity_overrides]:
        if check_id not in known_ids:
            warnings.append(f"config refers to unknown check id {check_id!r}")

    active_checks = [c for c in checks if c.id not in set(config.skip_checks)]

    issues: list[ParseIssue] = []
    resources = terraform_parser.parse_directory(
        path, errors=issues, exclude=config.exclude_paths
    ) + ansible_parser.parse_directory(path, errors=issues, exclude=config.exclude_paths)

    result = ScanResult(
        checks=active_checks, resource_count=len(resources), issues=issues, warnings=warnings
    )
    for check in active_checks:
        for resource in resources:
            if not evaluate(check, resource):
                continue
            finding = make_finding(check, resource)
            override = config.severity_overrides.get(check.id)
            if override is not None:
                finding = finding.model_copy(update={"severity": override})

            reason = suppress.inline_reason(finding, resource.end_line)
            if reason is None:
                rule = next((r for r in config.ignore if r.matches(finding, path)), None)
                reason = rule.reason if rule else None

            if reason is None:
                result.findings.append(finding)
            else:
                result.suppressed.append(Suppression(finding=finding, reason=reason))
    return result
