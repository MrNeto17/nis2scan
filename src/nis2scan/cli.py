from __future__ import annotations

import sys
from importlib import resources
from pathlib import Path

import typer
from rich.console import Console

from nis2scan import __version__
from nis2scan.engine import run_checks
from nis2scan.loader import CheckLoadError, load_checks
from nis2scan.parsers.terraform import parse_directory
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
    fail_on: str | None = typer.Option(  # noqa: B008
        None, help="Exit non-zero if a finding at or above this severity exists."
    ),
) -> None:
    """Scan infrastructure code under PATH and report NIS2 compliance findings."""
    checks_dir = checks_dir or _default_checks_dir()

    console.print(f"\n  nis2scan v{__version__} — scanning {path}\n")

    try:
        checks = load_checks(checks_dir)
    except CheckLoadError as exc:
        console.print(f"[bold red]Error loading checks:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    resources_found = parse_directory(path)
    findings = run_checks(checks, resources_found)

    console.print(f"  Parsed {len(resources_found)} resources against {len(checks)} checks")
    if findings:
        console.print(f"  [bold red]✖ {len(findings)} findings[/bold red]\n")
    else:
        console.print("  [bold green]✔ No findings[/bold green]\n")

    print_findings(findings)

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
