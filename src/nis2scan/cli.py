from __future__ import annotations

import sys
from enum import StrEnum
from importlib import resources
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from nis2scan import __version__
from nis2scan.config import ConfigError, find_config, load_config
from nis2scan.loader import CheckLoadError, load_checks
from nis2scan.models import Check, Severity
from nis2scan.reporters import html as html_reporter
from nis2scan.reporters import json_out, sarif
from nis2scan.reporters.console import print_findings
from nis2scan.scanner import scan as run_scan

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8")

app = typer.Typer(add_completion=False, help="Compliance-as-code for the NIS2 Directive.")
checks_app = typer.Typer(help="Inspect the loaded check catalog.")
app.add_typer(checks_app, name="checks")

console = Console()

# Exit codes: 0 = scan ran (and --fail-on threshold not met), 1 = threshold met,
# 2 = the scan itself couldn't run (bad options, checks or config).
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


class OutputFormat(StrEnum):
    console = "console"
    json = "json"
    sarif = "sarif"


def _default_checks_dir() -> Path:
    """Checks shipped inside the installed package; the repo's checks/ in a dev checkout."""
    packaged = Path(str(resources.files("nis2scan") / "checks"))
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "checks"


def _load_checks_or_exit(checks_dir: Path | None, out: Console) -> list[Check]:
    checks_dir = checks_dir or _default_checks_dir()
    try:
        checks = load_checks(checks_dir)
    except CheckLoadError as exc:
        out.print(f"[bold red]Error loading checks:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=EXIT_ERROR) from exc
    if not checks:
        # Never report "no findings" when nothing was actually checked.
        out.print(f"[bold red]Error:[/bold red] no checks found in {escape(str(checks_dir))}")
        raise typer.Exit(code=EXIT_ERROR)
    return checks


@app.command()
def scan(
    path: Path = typer.Argument(  # noqa: B008
        ..., exists=True, file_okay=False, help="Directory to scan."
    ),
    checks_dir: Path = typer.Option(  # noqa: B008
        None, exists=True, file_okay=False, help="Directory of YAML checks to load."
    ),
    config_path: Path = typer.Option(  # noqa: B008
        None,
        "--config",
        exists=True,
        dir_okay=False,
        help="Config file (default: .nis2scan.yml in the scanned directory, if present).",
    ),
    report: Path = typer.Option(None, help="Write an HTML gap report to this path."),  # noqa: B008
    sarif_path: Path = typer.Option(  # noqa: B008
        None, "--sarif", help="Write a SARIF 2.1.0 file (for GitHub code scanning)."
    ),
    output_format: OutputFormat = typer.Option(  # noqa: B008
        OutputFormat.console, "--format", case_sensitive=False, help="Output on stdout."
    ),
    fail_on: Severity | None = typer.Option(  # noqa: B008
        None,
        case_sensitive=False,
        help="Exit with code 1 if a finding at or above this severity exists.",
    ),
) -> None:
    """Scan infrastructure code under PATH and report NIS2 compliance findings."""
    # With machine-readable output, stdout carries only the payload; progress goes to stderr.
    info = console if output_format == OutputFormat.console else Console(stderr=True)

    info.print(f"\n  nis2scan v{__version__} — scanning {escape(str(path))}\n")

    checks = _load_checks_or_exit(checks_dir, info)

    config_path = config_path or find_config(path)
    try:
        config = load_config(config_path) if config_path else None
    except ConfigError as exc:
        info.print(f"[bold red]Error loading config:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=EXIT_ERROR) from exc
    if config_path:
        info.print(f"  Using config {escape(str(config_path))}")

    result = run_scan(path, checks, config)

    for warning in result.warnings:
        info.print(f"  [yellow]⚠ {escape(warning)}[/yellow]")
    for issue in result.issues:
        info.print(
            f"  [yellow]⚠ Skipped {escape(str(issue.file))}: {escape(issue.message)}[/yellow]"
        )

    info.print(f"  Parsed {result.resource_count} resources against {len(result.checks)} checks")
    suppressed_note = f" ({len(result.suppressed)} suppressed)" if result.suppressed else ""
    if result.findings:
        info.print(f"  [bold red]✖ {len(result.findings)} findings[/bold red]{suppressed_note}\n")
    else:
        info.print(f"  [bold green]✔ No findings[/bold green]{suppressed_note}\n")

    if output_format == OutputFormat.json:
        print(json_out.render_findings(result.findings))
    elif output_format == OutputFormat.sarif:
        print(sarif.render_sarif(result.findings, result.checks, result.suppressed))
    else:
        print_findings(result.findings)

    if report is not None:
        html_reporter.write_report(
            result.findings,
            report,
            scan_path=path,
            resource_count=result.resource_count,
            check_count=len(result.checks),
            suppressed=result.suppressed,
        )
        info.print(f"\n  Gap report written to {escape(str(report))}")

    if sarif_path is not None:
        sarif.write_sarif(result.findings, result.checks, sarif_path, result.suppressed)
        info.print(f"  SARIF written to {escape(str(sarif_path))}")

    if fail_on is not None and any(f.severity.rank >= fail_on.rank for f in result.findings):
        raise typer.Exit(code=EXIT_THRESHOLD)


@checks_app.command("list")
def checks_list(
    checks_dir: Path = typer.Option(  # noqa: B008
        None, exists=True, file_okay=False, help="Directory of YAML checks to load."
    ),
) -> None:
    """List all loaded checks and their NIS2 mapping."""
    checks = _load_checks_or_exit(checks_dir, console)

    for check in checks:
        console.print(
            f"[bold]{check.id}[/bold]  {escape(check.title)}  "
            f"[dim]Art. {check.nis2.article} — {escape(check.nis2.area)}[/dim]"
        )


if __name__ == "__main__":
    app()
