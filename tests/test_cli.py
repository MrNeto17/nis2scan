import json
from pathlib import Path

from typer.testing import CliRunner

from nis2scan.cli import app

runner = CliRunner()
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-infra"


def test_scan_reports_findings_from_vulnerable_infra() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR)])

    assert result.exit_code == 0
    assert "25 findings" in result.stdout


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
    assert len(findings) == 25
    assert {"check_id", "title", "nis2", "severity", "source_file", "line", "remediation"} <= set(
        findings[0].keys()
    )


def test_scan_report_writes_html_gap_report(tmp_path: Path) -> None:
    report_path = tmp_path / "report.html"

    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--report", str(report_path)])

    assert result.exit_code == 0
    html = report_path.read_text(encoding="utf-8")
    assert "nis2scan gap report" in html
    assert "Cryptography and encryption" in html
    assert "Incident handling" in html
