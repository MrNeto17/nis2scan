from pathlib import Path

from nis2scan.engine import evaluate, run_checks
from nis2scan.models import Check, Detect, Nis2Mapping, Resource, Severity


def _check(resource_types: list[str], *conditions: dict, targets: list[str] | None = None) -> Check:
    return Check(
        id="TEST-001",
        title="Example check",
        nis2=Nis2Mapping(article="21(2)(h)", area="Cryptography and encryption"),
        severity=Severity.high,
        targets=targets or ["terraform"],
        detect=Detect(resource_types=resource_types, conditions=list(conditions)),
        remediation="Fix it.",
    )


def _resource(
    resource_type: str, attributes: dict, line: int = 1, source: str = "terraform"
) -> Resource:
    return Resource(
        type=resource_type,
        name="thing",
        attributes=attributes,
        source_file=Path("main.tf"),
        line=line,
        source=source,
    )


def test_equals_operator_matches() -> None:
    check = _check(
        ["aws_s3_bucket"], {"attribute": "acl", "operator": "equals", "value": "public-read"}
    )
    assert evaluate(check, _resource("aws_s3_bucket", {"acl": "public-read"})) is True
    assert evaluate(check, _resource("aws_s3_bucket", {"acl": "private"})) is False


def test_resource_type_must_match() -> None:
    check = _check(
        ["aws_s3_bucket"], {"attribute": "acl", "operator": "equals", "value": "public-read"}
    )
    other = _resource("aws_iam_policy", {"acl": "public-read"})
    assert evaluate(check, other) is False


def test_contains_operator_on_nested_list_attribute() -> None:
    check = _check(
        ["aws_security_group"],
        {"attribute": "ingress.cidr_blocks", "operator": "contains", "value": "0.0.0.0"},
    )
    resource = _resource(
        "aws_security_group",
        {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]},
    )
    assert evaluate(check, resource) is True


def test_not_exists_operator() -> None:
    check = _check(["aws_s3_bucket"], {"attribute": "encryption", "operator": "not_exists"})
    assert evaluate(check, _resource("aws_s3_bucket", {"acl": "private"})) is True
    assert evaluate(check, _resource("aws_s3_bucket", {"encryption": "aes256"})) is False


def test_multiple_conditions_are_anded() -> None:
    check = _check(
        ["module"],
        {"attribute": "source", "operator": "contains", "value": "github.com"},
        {"attribute": "source", "operator": "not_contains", "value": "?ref="},
    )
    assert evaluate(check, _resource("module", {"source": "github.com/foo/bar"})) is True
    assert evaluate(check, _resource("module", {"source": "github.com/foo/bar?ref=v1.0"})) is False
    assert evaluate(check, _resource("module", {"source": "terraform-aws-modules/vpc/aws"})) is (
        False
    )


def test_check_only_matches_resources_from_its_targets() -> None:
    check = _check(
        ["service"],
        {"attribute": "state", "operator": "equals", "value": "stopped"},
        targets=["ansible"],
    )
    ansible_resource = _resource("service", {"state": "stopped"}, source="ansible")
    terraform_resource = _resource("service", {"state": "stopped"}, source="terraform")

    assert evaluate(check, ansible_resource) is True
    assert evaluate(check, terraform_resource) is False


def test_run_checks_produces_finding_with_file_and_line() -> None:
    check = _check(
        ["aws_s3_bucket"], {"attribute": "acl", "operator": "equals", "value": "public-read"}
    )
    resource = _resource("aws_s3_bucket", {"acl": "public-read"}, line=42)

    findings = run_checks([check], [resource])

    assert len(findings) == 1
    assert findings[0].check_id == "TEST-001"
    assert findings[0].line == 42
    assert findings[0].source_file == Path("main.tf")
