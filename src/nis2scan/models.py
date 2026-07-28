from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Resource(BaseModel):
    """A single infrastructure resource, normalized from any parser (Terraform, Ansible, ...)."""

    type: str
    name: str
    attributes: dict[str, Any]
    source_file: Path
    line: int
    source: Literal["terraform", "ansible"]


class Nis2Mapping(BaseModel):
    article: str
    area: str


class Condition(BaseModel):
    attribute: str
    operator: Literal[
        "equals",
        "not_equals",
        "contains",
        "not_contains",
        "exists",
        "not_exists",
    ]
    value: Any = None


class Detect(BaseModel):
    """Naive matcher: resource type(s) + attribute conditions, all of which must hold (AND)."""

    resource_types: list[str]
    conditions: list[Condition]


class Check(BaseModel):
    id: str
    title: str
    nis2: Nis2Mapping
    severity: Severity
    targets: list[Literal["terraform", "ansible"]]
    detect: Detect
    remediation: str


class Finding(BaseModel):
    check_id: str
    title: str
    nis2: Nis2Mapping
    severity: Severity
    source_file: Path
    line: int
    remediation: str


class Report(BaseModel):
    findings: list[Finding] = Field(default_factory=list)

    def findings_by_area(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.nis2.area, []).append(finding)
        return grouped
