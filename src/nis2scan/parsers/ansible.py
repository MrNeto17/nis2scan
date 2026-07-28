from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from nis2scan.models import Resource

# Task-level directives that are never the module invocation itself.
_NON_MODULE_KEYS = {
    "__line__",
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
    """A SafeLoader that stamps every mapping with the source line it started on."""


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.Node, deep: bool = False) -> dict:
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _strip_line_markers(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_line_markers(v) for k, v in value.items() if k != "__line__"}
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
    text = path.read_text()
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
                    name=task.get("name", f"unnamed-task-line-{line}"),
                    attributes=_strip_line_markers(attributes),
                    source_file=path,
                    line=line,
                    source="ansible",
                )
            )
    return resources


def parse_directory(root: Path) -> list[Resource]:
    """Parse every playbook YAML file under root into normalized Resource objects."""
    resources = []
    yaml_files = sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml"))
    for yaml_file in sorted(yaml_files):
        resources.extend(parse_file(yaml_file))
    return resources
