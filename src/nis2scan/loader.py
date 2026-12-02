from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from nis2scan.models import Check


class CheckLoadError(Exception):
    """A check file failed to parse or validate. Always names the offending file."""


def load_check_file(path: Path) -> Check:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as exc:
        raise CheckLoadError(f"{path}: invalid YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise CheckLoadError(f"{path}: check must be a YAML mapping, got {type(raw).__name__}")

    try:
        return Check.model_validate(raw)
    except ValidationError as exc:
        raise CheckLoadError(f"{path}: invalid check schema:\n{exc}") from exc


def load_checks(checks_dir: Path) -> list[Check]:
    checks = []
    for check_file in sorted(checks_dir.rglob("*.yaml")) + sorted(checks_dir.rglob("*.yml")):
        checks.append(load_check_file(check_file))
    return checks
