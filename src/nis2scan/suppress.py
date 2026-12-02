"""Inline suppressions: `# nis2scan:ignore CHECK-ID[, CHECK-ID] [-- reason]`.

Works in Terraform (`#`, `//`, `/* */`) and YAML (`#`) comments. The directive applies to
the resource whose block contains it, or that starts on the line right after it. With no
check ids it silences every check on that resource.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from nis2scan.models import Finding
from nis2scan.parsers import read_source

_DIRECTIVE = re.compile(r"(?:#|//|/\*)\s*nis2scan:ignore\b(?P<rest>.*)$", re.IGNORECASE)
_CHECK_ID = re.compile(r"[A-Za-z]+-\d+")

ALL = "*"


class Directive:
    __slots__ = ("check_ids", "reason")

    def __init__(self, check_ids: frozenset[str], reason: str) -> None:
        self.check_ids = check_ids
        self.reason = reason

    def covers(self, check_id: str) -> bool:
        return ALL in self.check_ids or check_id.upper() in self.check_ids


def parse_directives(text: str) -> dict[int, Directive]:
    """Map 1-based line number → directive found on that line."""
    directives = {}
    for number, line in enumerate(text.splitlines(), start=1):
        match = _DIRECTIVE.search(line)
        if not match:
            continue
        rest = match.group("rest").removesuffix("*/")
        ids_part, _, reason = rest.partition("--")
        ids = frozenset(i.upper() for i in _CHECK_ID.findall(ids_part)) or frozenset({ALL})
        directives[number] = Directive(ids, reason.strip() or "inline nis2scan:ignore")
    return directives


@lru_cache(maxsize=512)
def _directives_for(path: Path) -> dict[int, Directive]:
    try:
        return parse_directives(read_source(path))
    except OSError:
        return {}


def inline_reason(finding: Finding, end_line: int | None) -> str | None:
    """The suppression reason if an inline directive covers this finding, else None."""
    directives = _directives_for(finding.source_file)
    if not directives:
        return None
    last = end_line if end_line is not None else finding.line
    for number in range(finding.line - 1, last + 1):
        directive = directives.get(number)
        if directive and directive.covers(finding.check_id):
            return directive.reason
    return None


def clear_cache() -> None:
    _directives_for.cache_clear()
