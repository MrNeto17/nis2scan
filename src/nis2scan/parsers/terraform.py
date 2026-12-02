from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import hcl2
from hcl2.utils import SerializationOptions

from nis2scan.models import ParseIssue, Resource
from nis2scan.parsers import iter_files, read_source

_SERIALIZATION_OPTIONS = SerializationOptions(strip_string_quotes=True, with_comments=False)

# `${var.name}` / `${local.name}` as python-hcl2 serializes bare references.
_REFERENCE = re.compile(r"\$\{(var|local)\.([A-Za-z_][A-Za-z0-9_-]*)\}")
_MAX_REFERENCE_DEPTH = 10

Symbols = dict[str, Any]


def _strip_block_markers(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_block_markers(v) for k, v in value.items() if k != "__is_block__"}
    if isinstance(value, list):
        return [_strip_block_markers(v) for v in value]
    return value


def _hcl_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _substitute(value: Any, symbols: Symbols, depth: int = 0) -> Any:
    """Replace `var.*` / `local.*` references with their known values.

    A string that is exactly one reference takes the referenced value as-is (so
    `cidr_blocks = var.open` becomes the list). References inside a longer string are
    interpolated when the value is a scalar. Unknown references are left untouched.
    """
    if depth > _MAX_REFERENCE_DEPTH:
        return value
    if isinstance(value, dict):
        return {k: _substitute(v, symbols, depth) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, symbols, depth) for v in value]
    if not isinstance(value, str) or "${" not in value:
        return value

    whole = _REFERENCE.fullmatch(value)
    if whole:
        key = f"{whole.group(1)}.{whole.group(2)}"
        if key in symbols:
            return _substitute(symbols[key], symbols, depth + 1)
        return value

    def _inline(match: re.Match[str]) -> str:
        key = f"{match.group(1)}.{match.group(2)}"
        if key not in symbols:
            return match.group(0)
        resolved = _substitute(symbols[key], symbols, depth + 1)
        if isinstance(resolved, dict | list):
            return match.group(0)
        return _hcl_scalar(resolved)

    return _REFERENCE.sub(_inline, value)


def _collect_symbols(data: dict[str, Any]) -> Symbols:
    """`variable` defaults and `locals` values declared in one parsed file."""
    symbols: Symbols = {}
    for block in data.get("variable", []):
        for name, body in block.items():
            if isinstance(body, dict) and "default" in body:
                symbols[f"var.{name}"] = _strip_block_markers(body["default"])
    for block in data.get("locals", []):
        for name, value in block.items():
            if name != "__is_block__":
                symbols[f"local.{name}"] = _strip_block_markers(value)
    return symbols


def _block_spans(text: str, keyword: str) -> list[tuple[int, int]]:
    """(start, end) line of each top-level `<keyword> ... {...}` block, in source order."""
    tree = hcl2.parses_to_tree(text)
    body = tree.children[0]
    spans = []
    for block in body.children:
        if getattr(block, "data", None) != "block":
            continue
        block_keyword = block.children[0].children[0]
        if str(block_keyword) == keyword:
            spans.append((block.meta.line, block.meta.end_line))
    return spans


def _span(spans: list[tuple[int, int]], index: int) -> tuple[int, int]:
    return spans[index] if index < len(spans) else (1, 1)


def _resources(path: Path, text: str, data: dict[str, Any], symbols: Symbols) -> list[Resource]:
    resources = []

    # `resource "type" "name" { ... }` — double-labeled blocks.
    spans = _block_spans(text, "resource")
    for index, block in enumerate(data.get("resource", [])):
        start, end = _span(spans, index)
        for resource_type, named in block.items():
            for resource_name, attributes in named.items():
                resources.append(
                    Resource(
                        type=resource_type,
                        name=resource_name,
                        attributes=_substitute(_strip_block_markers(attributes), symbols),
                        source_file=path,
                        line=start,
                        end_line=end,
                        source="terraform",
                    )
                )

    # `module "name" { ... }` — single-labeled blocks, normalized to type "module".
    spans = _block_spans(text, "module")
    for index, block in enumerate(data.get("module", [])):
        start, end = _span(spans, index)
        for module_name, attributes in block.items():
            resources.append(
                Resource(
                    type="module",
                    name=module_name,
                    attributes=_substitute(_strip_block_markers(attributes), symbols),
                    source_file=path,
                    line=start,
                    end_line=end,
                    source="terraform",
                )
            )
    return resources


def _load(path: Path) -> tuple[str, dict[str, Any]]:
    text = read_source(path)
    return text, hcl2.loads(text, serialization_options=_SERIALIZATION_OPTIONS)


def _describe(exc: Exception) -> str:
    first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    return f"{type(exc).__name__}: {first_line}" if first_line else type(exc).__name__


def parse_file(path: Path) -> list[Resource]:
    """Parse a single .tf file. Variables/locals declared in the same file are resolved."""
    text, data = _load(path)
    return _resources(path, text, data, _collect_symbols(data))


def parse_directory(
    root: Path,
    errors: list[ParseIssue] | None = None,
    exclude: Iterable[str] = (),
) -> list[Resource]:
    """Parse every .tf file under root into normalized Resource objects.

    Each directory is a Terraform module: variables and locals declared anywhere in it are
    resolved for all its files, with values from `terraform.tfvars` / `*.auto.tfvars`
    overriding variable defaults. Files that fail to parse are skipped and reported in
    `errors` (when given) instead of aborting the whole scan.
    """
    issues = errors if errors is not None else []
    exclude = list(exclude)

    by_module: dict[Path, list[tuple[Path, str, dict[str, Any]]]] = defaultdict(list)
    for tf_file in iter_files(root, ["*.tf"], exclude):
        try:
            text, data = _load(tf_file)
        except Exception as exc:  # any parser failure must not stop the whole scan
            issues.append(ParseIssue(file=tf_file, message=_describe(exc)))
            continue
        by_module[tf_file.parent].append((tf_file, text, data))

    tfvars_by_module: dict[Path, Symbols] = defaultdict(dict)
    tfvars_files = iter_files(root, ["terraform.tfvars", "*.auto.tfvars"], exclude)
    # terraform.tfvars first, then *.auto.tfvars in lexical order — Terraform's precedence.
    for tfvars in sorted(tfvars_files, key=lambda p: (p.name != "terraform.tfvars", p.name)):
        try:
            _, values = _load(tfvars)
        except Exception as exc:
            issues.append(ParseIssue(file=tfvars, message=_describe(exc)))
            continue
        for name, value in values.items():
            tfvars_by_module[tfvars.parent][f"var.{name}"] = _strip_block_markers(value)

    resources = []
    for module_dir in sorted(by_module):
        files = by_module[module_dir]
        symbols: Symbols = {}
        for _, _, data in files:
            symbols.update(_collect_symbols(data))
        symbols.update(tfvars_by_module.get(module_dir, {}))
        for tf_file, text, data in files:
            try:
                resources.extend(_resources(tf_file, text, data, symbols))
            except Exception as exc:
                issues.append(ParseIssue(file=tf_file, message=_describe(exc)))
    return resources
