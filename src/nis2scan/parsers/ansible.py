from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from nis2scan.models import ParseIssue, Resource
from nis2scan.parsers import iter_files, read_source

_LINE_KEYS = {"__line__", "__end_line__"}

# Task-level directives that are never the module invocation itself.
_NON_MODULE_KEYS = _LINE_KEYS | {
    "name",
    "become",
    "become_user",
    "when",
    "tags",
    "notify",
    "register",
    "loop",
    "loop_control",
    "with_items",
    "vars",
    "ignore_errors",
    "changed_when",
    "failed_when",
    "delegate_to",
    "environment",
    "no_log",
    "block",
    "rescue",
    "always",
}


class _LineLoader(yaml.SafeLoader):
    """A SafeLoader that stamps every mapping with the source lines it spans."""


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.Node, deep: bool = False) -> dict:
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    start = node.start_mark.line + 1
    mapping["__line__"] = start
    # A block mapping's end_mark sits on the *next* token (the next `- name:` or a dedent),
    # so its 0-based line is the 1-based last line of this mapping. A flow mapping `{...}`
    # ends on its own line, just after the closing brace.
    end = node.end_mark.line + 1 if node.flow_style else node.end_mark.line
    mapping["__end_line__"] = max(start, end)
    return mapping


def _trim_end(lines: list[str], start: int, end: int) -> int:
    """Pull end back over trailing blank/comment lines, which belong to whatever follows."""
    while end > start:
        stripped = lines[end - 1].strip() if end - 1 < len(lines) else ""
        if stripped and not stripped.startswith("#"):
            break
        end -= 1
    return end


_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _strip_line_markers(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_line_markers(v) for k, v in value.items() if k not in _LINE_KEYS}
    if isinstance(value, list):
        return [_strip_line_markers(v) for v in value]
    return value


def _module_invocation(task: dict[str, Any]) -> tuple[str, Any] | None:
    for key, value in task.items():
        if key not in _NON_MODULE_KEYS:
            return key, value
    return None


def parse_file(path: Path) -> list[Resource]:
    """Parse a single Ansible playbook file into normalized Resource objects.

    Only `tasks:` are considered — handlers, roles, and imports are out of
    scope for this naive first pass. Files that aren't shaped like a
    playbook (a list of plays) are silently skipped, since a target
    directory may contain unrelated YAML.
    """
    text = read_source(path)
    lines = text.splitlines()
    plays = yaml.load(text, Loader=_LineLoader) or []
    if not isinstance(plays, list):
        return []

    resources = []
    for play in plays:
        if not isinstance(play, dict):
            continue
        for task in play.get("tasks", []) or []:
            if not isinstance(task, dict):
                continue
            invocation = _module_invocation(task)
            if invocation is None:
                continue
            module_key, args = invocation
            module_type = module_key.rsplit(".", 1)[-1]
            attributes = args if isinstance(args, dict) else {"__raw__": args}
            line = task["__line__"]
            resources.append(
                Resource(
                    type=module_type,
                    name=str(task.get("name", f"unnamed-task-line-{line}")),
                    attributes=_strip_line_markers(attributes),
                    source_file=path,
                    line=line,
                    end_line=_trim_end(lines, line, task.get("__end_line__", line)),
                    source="ansible",
                )
            )
    return resources


def parse_directory(
    root: Path,
    errors: list[ParseIssue] | None = None,
    exclude: Iterable[str] = (),
) -> list[Resource]:
    """Parse every playbook YAML file under root into normalized Resource objects.

    Files with invalid YAML are skipped and reported in `errors` (when given).
    """
    issues = errors if errors is not None else []
    resources = []
    for yaml_file in iter_files(root, ["*.yml", "*.yaml"], exclude):
        if yaml_file.name in (".nis2scan.yml", ".nis2scan.yaml"):
            continue
        try:
            resources.extend(parse_file(yaml_file))
        except yaml.YAMLError as exc:
            first_line = str(exc).strip().splitlines()[0]
            issues.append(ParseIssue(file=yaml_file, message=f"invalid YAML: {first_line}"))
    return resources
