import json
from pathlib import Path

from typer.testing import CliRunner

from nis2scan.cli import app

runner = CliRunner()
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-infra"


def test_scan_reports_findings_from_vulnerable_infra() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR)])

    assert result.exit_code == 0
    assert "28 findings" in result.stdout


def test_scan_fail_on_exits_nonzero_when_threshold_met() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--fail-on", "high"])

    assert result.exit_code == 1


def test_checks_list_shows_all_checks() -> None:
    result = runner.invoke(app, ["checks", "list"])

    assert result.exit_code == 0
    assert "TLS-001" in result.stdout
    assert "IAM-001" in result.stdout
    assert "STORAGE-001" in result.stdout


def test_scan_format_json_is_valid_and_machine_stable(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--format", "json"])

    assert result.exit_code == 0
    findings = json.loads(result.stdout)
    assert len(findings) == 28
    assert {
        "check_id",
        "title",
        "nis2",
        "severity",
        "source_file",
        "line",
        "resource",
        "remediation",
    } <= set(findings[0].keys())


def test_scan_report_writes_html_gap_report(tmp_path: Path) -> None:
    report_path = tmp_path / "report.html"

    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--report", str(report_path)])

    assert result.exit_code == 0
    html = report_path.read_text(encoding="utf-8")
    assert "nis2scan gap report" in html
    assert "Cryptography and encryption" in html
    assert "Incident handling" in html
    assert "aws_db_instance.customers" in html


def test_fail_on_is_case_insensitive() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--fail-on", "HIGH"])

    assert result.exit_code == 1


def test_invalid_fail_on_is_a_usage_error_not_a_crash() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--fail-on", "extreme"])

    assert result.exit_code == 2
    assert not isinstance(result.exception, ValueError)


def test_invalid_format_is_a_usage_error() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--format", "xml"])

    assert result.exit_code == 2


def test_broken_file_is_skipped_with_a_warning(tmp_path: Path) -> None:
    (tmp_path / "broken.tf").write_text('resource "aws_s3_bucket" "x" {\n')
    (tmp_path / "ok.tf").write_text('resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n')

    result = runner.invoke(app, ["scan", str(tmp_path), "--fail-on", "critical"])

    assert result.exit_code == 1  # the good file was still scanned
    assert "Skipped" in result.stdout
    assert "broken.tf" in result.stdout


def test_empty_checks_dir_is_an_error_not_a_clean_scan(tmp_path: Path) -> None:
    empty = tmp_path / "no-checks"
    empty.mkdir()

    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--checks-dir", str(empty)])

    assert result.exit_code == 2
    assert "no checks found" in result.stdout


def test_default_checks_dir_has_the_catalog() -> None:
    from nis2scan.cli import _default_checks_dir
    from nis2scan.loader import load_checks

    assert len(load_checks(_default_checks_dir())) >= 28


def test_format_sarif_is_valid_sarif() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--format", "sarif"])

    assert result.exit_code == 0
    log = json.loads(result.stdout)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "nis2scan"
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert "ACCESS-002" in rule_ids
    assert len(run["results"]) == 28
    first = run["results"][0]
    assert first["ruleId"] in rule_ids
    assert first["level"] in {"error", "warning", "note"}
    location = first["locations"][0]["physicalLocation"]
    assert not location["artifactLocation"]["uri"].startswith("C:")
    assert "\\" not in location["artifactLocation"]["uri"]
    assert location["region"]["startLine"] >= 1


def test_sarif_option_writes_file_alongside_console_output(tmp_path: Path) -> None:
    sarif_path = tmp_path / "out.sarif"

    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--sarif", str(sarif_path)])

    assert result.exit_code == 0
    assert "28 findings" in result.stdout
    assert len(json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]["results"]) == 28


def test_config_file_in_scan_root_is_picked_up(tmp_path: Path) -> None:
    (tmp_path / "storage.tf").write_text(
        'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n'
    )
    (tmp_path / ".nis2scan.yml").write_text(
        "ignore:\n  - check: STORAGE-001\n    reason: Public website bucket\n"
    )

    result = runner.invoke(app, ["scan", str(tmp_path), "--fail-on", "low"])

    assert result.exit_code == 0
    assert "1 suppressed" in result.stdout


def test_invalid_config_is_an_error(tmp_path: Path) -> None:
    (tmp_path / ".nis2scan.yml").write_text("skip_check: [TYPO]\n")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 2
    assert "Error loading config" in result.stdout
