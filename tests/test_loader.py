from pathlib import Path

import pytest

from nis2scan.loader import CheckLoadError, load_check_file, load_checks

VALID_CHECK = """
id: TEST-001
title: Example check
nis2:
  article: "21(2)(h)"
  area: "Cryptography and encryption"
severity: high
targets: [terraform]
detect:
  resource_types: [aws_s3_bucket]
  conditions:
    - attribute: acl
      operator: equals
      value: public-read
remediation: Do the right thing.
"""


def test_loads_valid_check(tmp_path: Path) -> None:
    check_file = tmp_path / "test-001.yaml"
    check_file.write_text(VALID_CHECK)

    check = load_check_file(check_file)

    assert check.id == "TEST-001"
    assert check.nis2.article == "21(2)(h)"
    assert check.detect.conditions[0].operator == "equals"


def test_malformed_yaml_names_the_file(tmp_path: Path) -> None:
    check_file = tmp_path / "broken.yaml"
    check_file.write_text("id: [unterminated")

    with pytest.raises(CheckLoadError, match="broken.yaml"):
        load_check_file(check_file)


def test_invalid_schema_names_the_file(tmp_path: Path) -> None:
    check_file = tmp_path / "missing-fields.yaml"
    check_file.write_text("id: TEST-002\ntitle: Missing everything else\n")

    with pytest.raises(CheckLoadError, match="missing-fields.yaml"):
        load_check_file(check_file)


def test_load_checks_loads_every_file_in_directory(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(VALID_CHECK)
    (tmp_path / "b.yaml").write_text(VALID_CHECK.replace("TEST-001", "TEST-003"))

    checks = load_checks(tmp_path)

    assert {c.id for c in checks} == {"TEST-001", "TEST-003"}
