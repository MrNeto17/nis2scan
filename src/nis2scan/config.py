"""Optional project config: `.nis2scan.yml` at the root of the scanned directory.

```yaml
skip_checks: [SUPPLY-001]             # never run these checks
exclude_paths: ["legacy/*"]           # don't parse these files (globs, relative to scan root)
severity_overrides:
  VULN-001: low
ignore:                               # accepted risks — reported as suppressed, not as findings
  - check: ACCESS-002                 # check id, globs allowed (e.g. "SUPPLY-*"); default "*"
    path: "bastion/*"                 # file glob relative to scan root; default "*"
    resource: aws_security_group.bastion   # resource address glob; default "*"
    reason: "Bastion host, restricted by NACL"
```
"""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from nis2scan.models import Finding, Severity

CONFIG_FILENAMES = (".nis2scan.yml", ".nis2scan.yaml")


class ConfigError(Exception):
    """The config file failed to parse or validate."""


class IgnoreRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check: str = "*"
    path: str = "*"
    resource: str = "*"
    reason: str = Field(min_length=1)

    def matches(self, finding: Finding, scan_root: Path) -> bool:
        return (
            fnmatch(finding.check_id, self.check)
            and fnmatch(_relative_posix(finding.source_file, scan_root), self.path)
            and fnmatch(finding.resource, self.resource)
        )


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skip_checks: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)
    ignore: list[IgnoreRule] = Field(default_factory=list)


def _relative_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def find_config(scan_root: Path) -> Path | None:
    for name in CONFIG_FILENAMES:
        candidate = scan_root / name
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path) -> Config:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: config must be a YAML mapping, got {type(raw).__name__}")
    try:
        return Config.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"{path}: invalid config:\n{exc}") from exc
