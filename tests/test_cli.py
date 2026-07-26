from pathlib import Path

from typer.testing import CliRunner

from nis2scan.cli import app

runner = CliRunner()
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-infra"


def test_scan_reports_findings_from_vulnerable_infra() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR)])

    assert result.exit_code == 0
    assert "3 findings" in result.stdout


def test_scan_fail_on_exits_nonzero_when_threshold_met() -> None:
    result = runner.invoke(app, ["scan", str(EXAMPLES_DIR), "--fail-on", "high"])

    assert result.exit_code == 1


def test_checks_list_shows_all_checks() -> None:
    result = runner.invoke(app, ["checks", "list"])

    assert result.exit_code == 0
    assert "TLS-001" in result.stdout
    assert "IAM-001" in result.stdout
    assert "STORAGE-001" in result.stdout
