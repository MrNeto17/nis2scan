from pathlib import Path

import pytest

from nis2scan.config import Config, ConfigError, IgnoreRule, load_config
from nis2scan.loader import load_checks
from nis2scan.models import Severity
from nis2scan.scanner import scan
from nis2scan.suppress import parse_directives

CHECKS = load_checks(Path(__file__).resolve().parents[1] / "checks")

PUBLIC_BUCKET = 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n'
UNENCRYPTED_DB = (
    'resource "aws_db_instance" "db" {\n'
    "  storage_encrypted   = false\n"
    "  deletion_protection = true\n"
    "}\n"
)


def _ids(findings) -> list[str]:
    return sorted(f.check_id for f in findings)


def test_parse_directives_reads_ids_and_reason() -> None:
    directives = parse_directives(
        "a = 1\n"
        "# nis2scan:ignore STORAGE-001, access-002 -- public website\n"
        "// nis2scan:ignore\n"
        "/* nis2scan:ignore CRYPTO-002 */\n"
        'b = "nis2scan:ignore not a comment"\n'
    )

    assert set(directives) == {2, 3, 4}
    assert directives[2].check_ids == {"STORAGE-001", "ACCESS-002"}
    assert directives[2].reason == "public website"
    assert directives[3].covers("ANY-001")
    assert directives[4].covers("CRYPTO-002")
    assert not directives[4].covers("CRYPTO-003")


@pytest.mark.parametrize(
    "tf",
    [
        "# nis2scan:ignore STORAGE-001 -- public website\n" + PUBLIC_BUCKET,
        'resource "aws_s3_bucket" "logs" {  # nis2scan:ignore STORAGE-001\n'
        '  acl = "public-read"\n}\n',
        'resource "aws_s3_bucket" "logs" {\n  acl = "public-read" # nis2scan:ignore\n}\n',
    ],
)
def test_inline_directive_suppresses_terraform_finding(tmp_path: Path, tf: str) -> None:
    (tmp_path / "s3.tf").write_text(tf)

    result = scan(tmp_path, CHECKS)

    assert result.findings == []
    assert _ids(s.finding for s in result.suppressed) == ["STORAGE-001"]


def test_inline_directive_only_covers_the_named_check(tmp_path: Path) -> None:
    (tmp_path / "db.tf").write_text("# nis2scan:ignore BACKUP-002\n" + UNENCRYPTED_DB)

    result = scan(tmp_path, CHECKS)

    assert "CRYPTO-002" in _ids(result.findings)
    assert result.suppressed == []


def test_inline_directive_does_not_leak_to_the_next_resource(tmp_path: Path) -> None:
    (tmp_path / "s3.tf").write_text(
        "# nis2scan:ignore STORAGE-001\n"
        + PUBLIC_BUCKET
        + "\n"
        + PUBLIC_BUCKET.replace('"logs"', '"other"')
    )

    result = scan(tmp_path, CHECKS)

    assert [f.resource for f in result.findings] == ["aws_s3_bucket.other"]
    assert len(result.suppressed) == 1


def test_inline_directive_in_ansible_task(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    # nis2scan:ignore LOG-002 -- logs shipped by the fluent-bit sidecar\n"
        "    - name: Disable rsyslog\n"
        "      service:\n"
        "        name: rsyslog\n"
        "        state: stopped\n"
    )

    result = scan(tmp_path, CHECKS)

    assert result.findings == []
    assert result.suppressed[0].reason == "logs shipped by the fluent-bit sidecar"


def test_ansible_directive_above_a_task_does_not_cover_the_previous_one(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: Disable rsyslog\n"
        "      service:\n"
        "        name: rsyslog\n"
        "        state: stopped\n"
        "\n"
        "    # nis2scan:ignore -- reviewed\n"
        "    - name: Disable updates\n"
        "      service:\n"
        "        name: unattended-upgrades\n"
        "        state: stopped\n"
    )

    result = scan(tmp_path, CHECKS)

    assert _ids(result.findings) == ["LOG-002"]
    assert _ids(s.finding for s in result.suppressed) == ["PATCH-002"]


def test_config_ignore_rule_by_check_path_and_resource(tmp_path: Path) -> None:
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "s3.tf").write_text(PUBLIC_BUCKET)
    (tmp_path / "s3.tf").write_text(PUBLIC_BUCKET.replace('"logs"', '"private"'))
    config = Config(
        ignore=[
            IgnoreRule(
                check="STORAGE-*",
                path="web/*",
                resource="aws_s3_bucket.logs",
                reason="static website",
            )
        ]
    )

    result = scan(tmp_path, CHECKS, config)

    assert [f.resource for f in result.findings] == ["aws_s3_bucket.private"]
    assert result.suppressed[0].reason == "static website"


def test_skip_checks_and_severity_overrides(tmp_path: Path) -> None:
    (tmp_path / "db.tf").write_text(UNENCRYPTED_DB)
    (tmp_path / "s3.tf").write_text(PUBLIC_BUCKET)
    config = Config(skip_checks=["STORAGE-001"], severity_overrides={"CRYPTO-002": Severity.low})

    result = scan(tmp_path, CHECKS, config)

    assert "STORAGE-001" not in _ids(result.findings)
    assert all(c.id != "STORAGE-001" for c in result.checks)
    crypto = next(f for f in result.findings if f.check_id == "CRYPTO-002")
    assert crypto.severity == Severity.low


def test_exclude_paths(tmp_path: Path) -> None:
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "s3.tf").write_text(PUBLIC_BUCKET)

    result = scan(tmp_path, CHECKS, Config(exclude_paths=["legacy/*"]))

    assert result.resource_count == 0


def test_unknown_check_ids_in_config_produce_warnings(tmp_path: Path) -> None:
    result = scan(tmp_path, CHECKS, Config(skip_checks=["NOPE-001"]))

    assert any("NOPE-001" in w for w in result.warnings)


def test_load_config_rejects_unknown_keys_and_missing_reason(tmp_path: Path) -> None:
    typo = tmp_path / "typo.yml"
    typo.write_text("skip_check: [STORAGE-001]\n")
    no_reason = tmp_path / "no-reason.yml"
    no_reason.write_text("ignore:\n  - check: STORAGE-001\n")

    with pytest.raises(ConfigError):
        load_config(typo)
    with pytest.raises(ConfigError):
        load_config(no_reason)


def test_load_config_empty_file_is_default(tmp_path: Path) -> None:
    empty = tmp_path / ".nis2scan.yml"
    empty.write_text("")

    assert load_config(empty) == Config()
