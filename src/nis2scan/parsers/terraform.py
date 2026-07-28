from __future__ import annotations

from pathlib import Path
from typing import Any

import hcl2
from hcl2.utils import SerializationOptions

from nis2scan.models import Resource

_SERIALIZATION_OPTIONS = SerializationOptions(strip_string_quotes=True, with_comments=False)


def _strip_block_markers(attributes: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in attributes.items() if k != "__is_block__"}


def _block_lines(text: str, keyword: str) -> list[int]:
    """Line number of each top-level `<keyword> ... {...}` block, in source order."""
    tree = hcl2.parses_to_tree(text)
    body = tree.children[0]
    lines = []
    for block in body.children:
        if getattr(block, "data", None) != "block":
            continue
        block_keyword = block.children[0].children[0]
        if str(block_keyword) == keyword:
            lines.append(block.meta.line)
    return lines


def _parse_resource_blocks(path: Path, data: dict[str, Any], text: str) -> list[Resource]:
    """`resource "type" "name" { ... }` — double-labeled blocks."""
    lines = _block_lines(text, "resource")
    resources = []
    for index, block in enumerate(data.get("resource", [])):
        for resource_type, named in block.items():
            for resource_name, attributes in named.items():
                resources.append(
                    Resource(
                        type=resource_type,
                        name=resource_name,
                        attributes=_strip_block_markers(attributes),
                        source_file=path,
                        line=lines[index] if index < len(lines) else 1,
                        source="terraform",
                    )
                )
    return resources


def _parse_module_blocks(path: Path, data: dict[str, Any], text: str) -> list[Resource]:
    """`module "name" { ... }` — single-labeled blocks, normalized to type "module"."""
    lines = _block_lines(text, "module")
    resources = []
    for index, block in enumerate(data.get("module", [])):
        for module_name, attributes in block.items():
            resources.append(
                Resource(
                    type="module",
                    name=module_name,
                    attributes=_strip_block_markers(attributes),
                    source_file=path,
                    line=lines[index] if index < len(lines) else 1,
                    source="terraform",
                )
            )
    return resources


def parse_file(path: Path) -> list[Resource]:
    """Parse a single .tf file into normalized Resource objects."""
    text = path.read_text()
    data = hcl2.loads(text, serialization_options=_SERIALIZATION_OPTIONS)
    return _parse_resource_blocks(path, data, text) + _parse_module_blocks(path, data, text)


def parse_directory(root: Path) -> list[Resource]:
    """Parse every .tf file under root into normalized Resource objects."""
    resources = []
    for tf_file in sorted(root.rglob("*.tf")):
        resources.extend(parse_file(tf_file))
    return resources
