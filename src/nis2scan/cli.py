from __future__ import annotations

import sys
from importlib import resources
from pathlib import Path

import typer
from rich.console import Console

from nis2scan import __version__
from nis2scan.engine import run_checks
from nis2scan.loader import CheckLoadError, load_checks
from nis2scan.parsers import ansible as ansible_parser
from nis2scan.parsers import terraform as terraform_parser
from nis2scan.reporters import html as html_reporter
from nis2scan.reporters import json_out
from nis2scan.reporters.console import print_findings

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8")

app = typer.Typer(add_completion=False, help="Compliance-as-code for the NIS2 Directive.")
checks_app = typer.Typer(help="Inspect the loaded check catalog.")
app.add_typer(checks_app, name="checks")

console = Console()


def _default_checks_dir() -> Path:
    repo_checks = Path(__file__).resolve().parents[2] / "checks"
    if repo_checks.is_dir():
        return repo_checks
    return Path(str(resources.files("nis2scan"))).parents[0] / "checks"


@app.command()
def scan(
    path: Path = typer.Argument(  # noqa: B008
        ..., exists=True, file_okay=False, help="Directory to scan."
    ),
    checks_dir: Path = typer.Option(None, help="Directory of YAML checks to load."),  # noqa: B008
    report: Path = typer.Option(None, help="Write an HTML gap report to this path."),  # noqa: B008
    output_format: str = typer.Option(  # noqa: B008
        "console", "--format", help="Output format: console or json."
    ),
    fail_on: str | None = typer.Option(  # noqa: B008
        None, help="Exit non-zero if a finding at or above this severity exists."
    ),
) -> None:
    """Scan infrastructure code under PATH and report NIS2 compliance findings."""
    if output_format not in ("console", "json"):
        console.print(
            f"[bold red]Invalid --format:[/bold red] {output_format!r} (use console or json)"
        )
        raise typer.Exit(code=2)

    checks_dir = checks_dir or _default_checks_dir()
    # In JSON mode stdout must carry only the JSON payload, so progress/errors go to stderr.
    info = console if output_format == "console" else Console(stderr=True)

    info.print(f"\n  nis2scan v{__version__} — scanning {path}\n")

    try:
        checks = load_checks(checks_dir)
    except CheckLoadError as exc:
        info.print(f"[bold red]Error loading checks:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    resources_found = terraform_parser.parse_directory(path) + ansible_parser.parse_directory(path)
    findings = run_checks(checks, resources_found)

    info.print(f"  Parsed {len(resources_found)} resources against {len(checks)} checks")
    if findings:
        info.print(f"  [bold red]✖ {len(findings)} findings[/bold red]\n")
    else:
        info.print("  [bold green]✔ No findings[/bold green]\n")

    if output_format == "json":
        print(json_out.render_findings(findings))
    else:
        print_findings(findings)

    if report is not None:
        html_reporter.write_report(
            findings,
            report,
            scan_path=path,
            resource_count=len(resources_found),
            check_count=len(checks),
        )
        info.print(f"\n  Gap report written to {report}")

    if fail_on is not None:
        severity_order = ["low", "medium", "high", "critical"]
        threshold = severity_order.index(fail_on.lower())
        if any(severity_order.index(f.severity.value) >= threshold for f in findings):
            raise typer.Exit(code=1)


@checks_app.command("list")
def checks_list(
    checks_dir: Path = typer.Option(None, help="Directory of YAML checks to load."),  # noqa: B008
) -> None:
    """List all loaded checks and their NIS2 mapping."""
    checks_dir = checks_dir or _default_checks_dir()

    try:
        checks = load_checks(checks_dir)
    except CheckLoadError as exc:
        console.print(f"[bold red]Error loading checks:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    for check in checks:
        console.print(
            f"[bold]{check.id}[/bold]  {check.title}  "
            f"[dim]Art. {check.nis2.article} — {check.nis2.area}[/dim]"
        )


if __name__ == "__main__":
    app()
