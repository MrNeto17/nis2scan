from pathlib import Path

from nis2scan.engine import evaluate, run_checks
from nis2scan.models import Check, Detect, Nis2Mapping, Resource, Severity


def _check(
    resource_types: list[str],
    *conditions: dict,
    targets: list[str] | None = None,
    within: str | None = None,
) -> Check:
    return Check(
        id="TEST-001",
        title="Example check",
        nis2=Nis2Mapping(article="21(2)(h)", area="Cryptography and encryption"),
        severity=Severity.high,
        targets=targets or ["terraform"],
        detect=Detect(resource_types=resource_types, within=within, conditions=list(conditions)),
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
    assert findings[0].resource == "aws_s3_bucket.thing"


def test_default_applies_when_attribute_is_missing() -> None:
    check = _check(
        ["aws_db_instance"],
        {"attribute": "storage_encrypted", "operator": "equals", "value": False, "default": False},
    )
    assert evaluate(check, _resource("aws_db_instance", {})) is True
    assert evaluate(check, _resource("aws_db_instance", {"storage_encrypted": False})) is True
    assert evaluate(check, _resource("aws_db_instance", {"storage_encrypted": True})) is False


def test_without_default_a_missing_attribute_does_not_match() -> None:
    check = _check(
        ["aws_db_instance"],
        {"attribute": "storage_encrypted", "operator": "equals", "value": False},
    )
    assert evaluate(check, _resource("aws_db_instance", {})) is False


def test_explicit_null_default_is_honoured() -> None:
    check = _check(
        ["thing"], {"attribute": "x", "operator": "equals", "value": None, "default": None}
    )
    assert evaluate(check, _resource("thing", {})) is True


def test_any_of_is_ored() -> None:
    check = _check(
        ["aws_security_group"],
        {
            "any_of": [
                {"attribute": "ingress.cidr_blocks", "operator": "equals", "value": "0.0.0.0/0"},
                {"attribute": "ingress.ipv6_cidr_blocks", "operator": "equals", "value": "::/0"},
            ]
        },
    )
    v4 = _resource("aws_security_group", {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]})
    v6 = _resource("aws_security_group", {"ingress": [{"ipv6_cidr_blocks": ["::/0"]}]})
    closed = _resource("aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]})
    assert evaluate(check, v4) is True
    assert evaluate(check, v6) is True
    assert evaluate(check, closed) is False


def test_within_requires_all_conditions_in_the_same_block() -> None:
    conditions = (
        {"attribute": "from_port", "operator": "equals", "value": 22},
        {"attribute": "cidr_blocks", "operator": "equals", "value": "0.0.0.0/0"},
    )
    # SSH restricted to the VPN, HTTPS open to the world: no single block is "SSH from anywhere".
    split = _resource(
        "aws_security_group",
        {
            "ingress": [
                {"from_port": 22, "cidr_blocks": ["10.8.0.0/16"]},
                {"from_port": 443, "cidr_blocks": ["0.0.0.0/0"]},
            ]
        },
    )
    same = _resource(
        "aws_security_group", {"ingress": [{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}
    )

    flat = _check(
        ["aws_security_group"],
        *({**c, "attribute": f"ingress.{c['attribute']}"} for c in conditions),
    )
    scoped = _check(["aws_security_group"], *conditions, within="ingress")

    assert evaluate(flat, split) is True  # the false positive `within` exists to prevent
    assert evaluate(scoped, split) is False
    assert evaluate(scoped, same) is True


def test_within_with_no_such_block_does_not_match() -> None:
    check = _check(
        ["aws_security_group"],
        {"attribute": "cidr_blocks", "operator": "not_exists"},
        within="ingress",
    )
    assert evaluate(check, _resource("aws_security_group", {"name": "x"})) is False


def test_ansible_resource_address_uses_task_name() -> None:
    check = _check(
        ["service"],
        {"attribute": "state", "operator": "equals", "value": "stopped"},
        targets=["ansible"],
    )
    resource = Resource(
        type="service",
        name="Disable rsyslog",
        attributes={"state": "stopped"},
        source_file=Path("site.yml"),
        line=3,
        source="ansible",
    )
    assert run_checks([check], [resource])[0].resource == "Disable rsyslog (service)"
