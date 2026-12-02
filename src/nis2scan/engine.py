from __future__ import annotations

from typing import Any

from nis2scan.models import AnyOf, Check, Condition, Finding, Resource


def _resolve(attributes: dict[str, Any], path: list[str]) -> list[Any]:
    """Resolve a dotted attribute path against a resource's attributes.

    Handles the shape python-hcl2 produces for nested blocks: a list of
    dicts (e.g. multiple `ingress { ... }` blocks). When the path walks
    into such a list, it's resolved against every item and the results
    are flattened.
    """
    if not path:
        return [attributes]

    key, *rest = path
    if not isinstance(attributes, dict) or key not in attributes:
        return []

    value = attributes[key]
    if isinstance(value, list):
        results: list[Any] = []
        for item in value:
            if isinstance(item, dict):
                results.extend(_resolve(item, rest))
            elif not rest:
                results.append(item)
        return results
    if isinstance(value, dict):
        return _resolve(value, rest)
    if not rest:
        return [value]
    return []


def _matches(condition: Condition, resolved: list[Any]) -> bool:
    if not resolved and condition.has_default:
        resolved = [condition.default]

    op = condition.operator
    if op == "exists":
        return len(resolved) > 0
    if op == "not_exists":
        return len(resolved) == 0
    if op == "equals":
        return any(v == condition.value for v in resolved)
    if op == "not_equals":
        return len(resolved) > 0 and all(v != condition.value for v in resolved)
    if op == "contains":
        return any(condition.value in v for v in resolved if isinstance(v, str))
    if op == "not_contains":
        return len(resolved) > 0 and all(
            not (isinstance(v, str) and condition.value in v) for v in resolved
        )
    raise ValueError(f"unknown operator: {op}")  # pragma: no cover — unreachable, enum-validated


def _holds(condition: Condition | AnyOf, scope: dict[str, Any]) -> bool:
    if isinstance(condition, AnyOf):
        return any(_holds(c, scope) for c in condition.any_of)
    return _matches(condition, _resolve(scope, condition.attribute.split(".")))


def evaluate(check: Check, resource: Resource) -> bool:
    if resource.source not in check.targets:
        return False
    if resource.type not in check.detect.resource_types:
        return False

    if check.detect.within:
        scopes = [
            s
            for s in _resolve(resource.attributes, check.detect.within.split("."))
            if isinstance(s, dict)
        ]
    else:
        scopes = [resource.attributes]

    return any(all(_holds(c, scope) for c in check.detect.conditions) for scope in scopes)


def make_finding(check: Check, resource: Resource) -> Finding:
    return Finding(
        check_id=check.id,
        title=check.title,
        nis2=check.nis2,
        severity=check.severity,
        source_file=resource.source_file,
        line=resource.line,
        resource=resource.address,
        remediation=check.remediation,
    )


def run_checks(checks: list[Check], resources: list[Resource]) -> list[Finding]:
    """Every (check, resource) match — no suppressions or config applied."""
    return [
        make_finding(check, resource)
        for check in checks
        for resource in resources
        if evaluate(check, resource)
    ]
