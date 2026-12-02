from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"

    @property
    def rank(self) -> int:
        """Higher is more severe: low=0 … critical=3."""
        return ["low", "medium", "high", "critical"].index(self.value)


class Resource(BaseModel):
    """A single infrastructure resource, normalized from any parser (Terraform, Ansible, ...)."""

    type: str
    name: str
    attributes: dict[str, Any]
    source_file: Path
    line: int
    end_line: int | None = None
    source: Literal["terraform", "ansible"]

    @property
    def address(self) -> str:
        """Human-readable identity: `aws_db_instance.main` or `Create user (user)`."""
        if self.source == "terraform":
            return f"{self.type}.{self.name}"
        return f"{self.name} ({self.type})"


class Nis2Mapping(BaseModel):
    article: str
    area: str


class Condition(BaseModel):
    """One attribute test.

    `default` is the value assumed when the attribute is absent from the code — use it when
    the provider's default is the insecure one (e.g. `storage_encrypted` defaults to false),
    so omitting the attribute is caught the same way as writing the insecure value.
    """

    model_config = ConfigDict(extra="forbid")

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
    default: Any = None

    @property
    def has_default(self) -> bool:
        return "default" in self.model_fields_set


class AnyOf(BaseModel):
    """OR-group: holds when at least one of its conditions holds."""

    model_config = ConfigDict(extra="forbid")

    any_of: list[Condition] = Field(min_length=1)


class Detect(BaseModel):
    """Resource type(s) + conditions, all of which must hold (AND).

    With `within`, conditions are evaluated against each nested block at that path
    (e.g. each `ingress { ... }`), and the check fires only if a single block satisfies
    all of them — so conditions can't be satisfied by two different blocks.
    """

    model_config = ConfigDict(extra="forbid")

    resource_types: list[str]
    within: str | None = None
    conditions: list[Condition | AnyOf]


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
    resource: str
    remediation: str


class Suppression(BaseModel):
    """A finding that matched but was silenced by an inline comment or the config file."""

    finding: Finding
    reason: str


class ParseIssue(BaseModel):
    """A file that couldn't be parsed. The scan carries on without it."""

    file: Path
    message: str


class Report(BaseModel):
    findings: list[Finding] = Field(default_factory=list)

    def findings_by_area(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {}
        for finding in self.findings:
            grouped.setdefault(finding.nis2.area, []).append(finding)
        return grouped
